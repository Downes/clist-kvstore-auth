# Which issuers a service trusts, from its home issuer's host agreements
# (draft host-agreements.md section 5.3.4, an addition to the CList
# service-authentication spec section 5).
#
# A service in allowlist mode that has a home issuer trusts:
#
#     home + the home issuer's `accepts` + local additions - local exclusions
#
# - The home issuer is the service's own kvstore (KVSTORE_URL). It can't be
#   excluded: to stop trusting it, change KVSTORE_URL.
# - Local additions (ALLOWED_KVSTORE_URLS) keep that variable's old meaning
#   during the transition.
# - Local exclusions (EXCLUDED_KVSTORE_URLS) win over both `accepts` and
#   additions ("local configuration wins").
#
# The home issuer's /.well-known/clist-service.json is read through the safe
# fetcher (spec section 8) at most every 10 minutes. A failed read is retried
# after a minute; the last good `accepts` list is kept for 24 hours, then
# dropped until a read succeeds. The first read happens in the request that
# needs it; later refreshes run in a background thread, so requests use the
# current list instead of waiting.
#
# Usage in a Flask service:
#     TRUST = IssuerTrust.from_env()
#     verify_service_token(auth, origin, trust="allowlist",
#                          issuers=TRUST.issuers())
#
# This set is for accepting users. It grants no administrative rights:
# is_admin() still reads ALLOWED_KVSTORE_URLS / KVSTORE_URL only.

import logging
import os
import threading
import time

from . import safe_fetch
from .safe_fetch import FetchError, canonical_origin

HOST_AGREEMENTS_SPEC = "https://w3id.org/clist/host-agreements"
DOCUMENT_PATH = "/.well-known/clist-service.json"

REFRESH_SECONDS = 600.0
RETRY_SECONDS = 60.0
KEEP_LAST_GOOD_SECONDS = 86400.0
MAX_ACCEPTS = 100

log = logging.getLogger(__name__)


def _origins(raw, label):
    """Canonical origins from a comma-separated setting. Entries that aren't
    canonical https origins are dropped and logged rather than repaired, so
    a typo narrows trust instead of widening it."""
    origins = []
    for entry in (raw or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        origin = canonical_origin(entry)
        if not origin:
            log.warning("Ignoring %s entry that is not a canonical https origin: %r",
                        label, entry)
        elif origin not in origins:
            origins.append(origin)
    return tuple(origins)


def parse_accepts(document, home, limit=MAX_ACCEPTS):
    """The `accepts` list from a home issuer's service document, as a tuple
    of canonical origins without the home issuer itself.

    A document with no host-agreements entry (an older kvstore) means "no
    agreements" and returns (). Invalid entries in `accepts` are dropped;
    anything past `limit` is dropped and logged. Raises FetchError if the
    document is malformed or describes some other address."""
    if not isinstance(document, dict):
        raise FetchError("service document is not an object")
    url = document.get("url")
    if url is not None and url != home + DOCUMENT_PATH:
        raise FetchError("service document url does not match the home issuer")
    specs = document.get("specs", {})
    if not isinstance(specs, dict):
        raise FetchError("service document specs is not an object")
    entries = specs.get(HOST_AGREEMENTS_SPEC)
    if entries is None:
        return ()
    if not isinstance(entries, list):
        raise FetchError("host-agreements entry is not a list")
    entry = next((e for e in entries
                  if isinstance(e, dict) and e.get("version") == "1.0"), None)
    if entry is None:
        return ()
    accepts = entry.get("accepts", [])
    if not isinstance(accepts, list):
        raise FetchError("accepts is not a list")

    result = []
    dropped = 0
    for value in accepts:
        origin = canonical_origin(value)
        if not origin or origin == home or origin in result:
            continue
        if len(result) >= limit:
            dropped += 1
            continue
        result.append(origin)
    if dropped:
        log.warning("Home issuer %s accepts more than %d hosts; ignored %d",
                    home, limit, dropped)
    return tuple(result)


class IssuerTrust:
    """The trusted-issuer set for one service. Thread-safe."""

    def __init__(self, home, additions=(), exclusions=(), *, fetch=None,
                 clock=time.monotonic, background=True,
                 refresh=REFRESH_SECONDS, retry=RETRY_SECONDS,
                 keep_last_good=KEEP_LAST_GOOD_SECONDS, max_accepts=MAX_ACCEPTS):
        if not home or canonical_origin(home) != home:
            raise ValueError(f"home issuer is not a canonical https origin: {home!r}")
        self.home = home
        self.additions = tuple(a for a in additions if a != home)
        self.exclusions = frozenset(e for e in exclusions if e != home)
        self._fetch = fetch or safe_fetch.fetch_json
        self._clock = clock
        self._background = background
        self._refresh = refresh
        self._retry = retry
        self._keep = keep_last_good
        self._max = max_accepts

        self._lock = threading.Lock()
        self._accepts = ()
        self._good_at = None        # clock time of the last good read
        self._next_read = None      # clock time the next read is due
        self._reading = False
        self._last = None           # last set returned, to log changes

    @classmethod
    def from_env(cls, **kwargs):
        """Home from KVSTORE_URL, additions from ALLOWED_KVSTORE_URLS,
        exclusions from EXCLUDED_KVSTORE_URLS."""
        home = os.environ.get("KVSTORE_URL", "")
        return cls(home,
                   _origins(os.environ.get("ALLOWED_KVSTORE_URLS"), "ALLOWED_KVSTORE_URLS"),
                   _origins(os.environ.get("EXCLUDED_KVSTORE_URLS"), "EXCLUDED_KVSTORE_URLS"),
                   **kwargs)

    def _read(self):
        """Read the home issuer's document once and record the result."""
        try:
            accepts = parse_accepts(self._fetch(self.home + DOCUMENT_PATH),
                                    self.home, self._max)
        except FetchError as exc:
            log.warning("Could not read host agreements from %s: %s", self.home, exc)
            with self._lock:
                self._next_read = self._clock() + self._retry
                self._reading = False
            return
        with self._lock:
            now = self._clock()
            self._accepts = accepts
            self._good_at = now
            self._next_read = now + self._refresh
            self._reading = False

    def _start_read_if_due(self):
        """Claim a due read. Returns 'inline' if the caller must do it now
        (no good list yet), 'background' if one was started, else None."""
        with self._lock:
            now = self._clock()
            if self._reading or (self._next_read is not None and now < self._next_read):
                return None
            self._reading = True
            first = self._good_at is None
        if first or not self._background:
            return "inline"
        threading.Thread(target=self._read, name="issuer-trust-refresh",
                         daemon=True).start()
        return "background"

    def issuers(self):
        """The trusted issuers, home first: home, then the home issuer's
        accepts, then local additions, without excluded ones."""
        if self._start_read_if_due() == "inline":
            self._read()
        with self._lock:
            accepts = self._accepts
            if self._good_at is not None and self._clock() - self._good_at > self._keep:
                accepts = ()
        result = [self.home]
        for origin in accepts + self.additions:
            if origin not in result and origin not in self.exclusions:
                result.append(origin)
        result = tuple(result)
        if result != self._last:
            log.info("Trusted issuers: %s", ", ".join(result))
            self._last = result
        return result
