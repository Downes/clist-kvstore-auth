# Signed-request verification (CList service-authentication spec, section 7:
# https://clist.mooc.ca/docs/service-authentication.md).
#
# A signed request carries an RFC 9421 HTTP Message Signature, label `clist`,
# made with an Ed25519 key. The key is named by `keyid`, a DID URL:
#   - did:key:z6Mk…#z6Mk…  a service key or shared identity presented as itself;
#     the key is decoded from the DID, with no network request;
#   - did:web:host:…#frag  a key linked to a did:web identity (spec 7.5); the
#     DID document is fetched through the safe fetcher, after issuer trust has
#     been applied to the host.
# This module checks one, in the spec's order (7.2), and returns the same
# (identity, None) | (None, (body, status)) shape as verify_service_token(),
# so a service can treat both credentials alike.
#
# Usage in a Flask service:
#     NONCES = SqliteNonceStore(os.path.join(DATA_DIR, "nonces.db"))
#     if is_signed_request(request.headers):
#         identity, err = verify_signed_request(
#             request.method, SERVICE_ORIGIN, request_target(request.environ),
#             request.headers, request.get_data(), nonce_store=NONCES,
#             trust="allowlist", issuers=TRUST.issuers(), key_users=True)
#         # on a 401, send ACCEPT_SIGNATURE as the Accept-Signature header
#
# Authentication ends here. A route that uses any other header to decide who
# may do what, or which data is acted on, MUST check that the header is in
# identity.covered, and refuse the request if not (spec 7.1).
#
# CORS (spec 7.3) is the app's or Caddy's job: allow the Signature,
# Signature-Input and Content-Digest request headers; expose WWW-Authenticate,
# Accept-Signature and Retry-After; never Access-Control-Allow-Credentials.
# Never log the Signature header (spec 11.1).

import base64
import hashlib
import re
import sqlite3
import threading
import time
from typing import NamedTuple, Optional, Tuple
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import safe_fetch
from .safe_fetch import FetchError, canonical_origin

LABEL = "clist"
TAG = "clist-v1"
ALG = "ed25519"
MAX_WINDOW = 60   # expires - created, seconds (spec 7.1)
SKEW = 60         # clock skew allowed either way (spec 7.2 step 3)
DID_DOC_TTL = 300  # a resolved did:web document is cached at most 5 min (7.5)

# Sent with a 401 (spec 11.1). A hint only: a request with a body must also
# cover content-digest and content-type.
ACCEPT_SIGNATURE = f'{LABEL}=("@method" "@target-uri");alg="{ALG}";tag="{TAG}"'

_REQUIRED_PARAMS = ("created", "expires", "nonce", "keyid", "alg", "tag")
_DERIVED = ("@method", "@target-uri")
_FIELD_NAME = re.compile(r"^[a-z0-9!#$%&'*+.^_`|~-]+$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_ED25519_MULTICODEC = b"\xed\x01"

_MSG_INVALID = "Invalid request signature."
_MSG_EXPIRED = "Request signature expired."
_MSG_DIGEST = "Content-Digest does not match the body."
_MSG_ISSUER = "Signing key's issuer is not trusted by this service."
_MSG_RESOLVE = "Signing key's DID document could not be fetched."
_MSG_KEY = "Signing key is not a valid key for this identity."
_MSG_REPLAY = "Request signature was already used."
_MSG_KEY_USERS = "This service does not accept key users."
_MSG_NONCE_STORE = "Replay check unavailable; try again later."


class SignedIdentity(NamedTuple):
    """Who signed the request. The first three fields match Identity, so
    ownership code that reads qualified_id works for either credential.

    username: display only. The did:web user name, or a shortened did:key.
    iss: the did:web host's origin; None for a did:key.
    qualified_id: the DID (the part of keyid before '#'). Use this for
        ownership and permission checks.
    keyid: the full DID URL that signed.
    covered: the covered component names, e.g. ("@method", "@target-uri",
        "content-digest", "content-type").
    key_user: True for a did:key identity (subject to key-user limits)."""
    username: str
    iss: Optional[str]
    qualified_id: str
    keyid: str
    covered: Tuple[str, ...]
    key_user: bool


class _Refused(Exception):
    def __init__(self, message, status=401):
        super().__init__(message)
        self.message = message
        self.status = status


def _fail(message, status=401):
    return None, ({"error": message}, status)


# ---------------------------------------------------------------------------
# Structured fields (RFC 8941): the subset the three headers use. Strict: a
# header that does not parse is refused, never repaired.

class _Token(str):
    """An sf-token, kept distinct from an sf-string."""


class _SFError(ValueError):
    pass


class _SFParser:
    def __init__(self, text):
        self.s = text
        self.i = 0

    def _peek(self):
        return self.s[self.i] if self.i < len(self.s) else ""

    def _sp(self):
        while self._peek() == " ":
            self.i += 1

    def _ows(self):
        while self._peek() in (" ", "\t") and self._peek():
            self.i += 1

    def dictionary(self):
        """Return [(key, value, params, raw_member_value)], duplicates kept
        so the caller can refuse them."""
        self._sp()
        members = []
        while self.i < len(self.s):
            key = self._key()
            if self._peek() == "=":
                self.i += 1
                start = self.i
                if self._peek() == "(":
                    value = self._inner_list()
                else:
                    value = self._bare_item()
                params = self._params()
                raw = self.s[start:self.i]
            else:
                value, raw = True, ""
                params = self._params()
            members.append((key, value, params, raw))
            self._ows()
            if self.i >= len(self.s):
                break
            if self._peek() != ",":
                raise _SFError("expected ','")
            self.i += 1
            self._ows()
            if self.i >= len(self.s):
                raise _SFError("trailing ','")
        return members

    def _inner_list(self):
        self.i += 1  # "("
        items = []
        while True:
            self._sp()
            if self._peek() == ")":
                self.i += 1
                return items
            item = self._bare_item()
            items.append((item, self._params()))
            if self._peek() not in (" ", ")"):
                raise _SFError("bad inner list")

    def _params(self):
        params = []
        while self._peek() == ";":
            self.i += 1
            self._sp()
            key = self._key()
            value = True
            if self._peek() == "=":
                self.i += 1
                value = self._bare_item()
            params.append((key, value))
        return params

    def _key(self):
        m = re.compile(r"[a-z*][a-z0-9_.*-]*").match(self.s, self.i)
        if not m:
            raise _SFError("bad key")
        self.i = m.end()
        return m.group(0)

    def _bare_item(self):
        c = self._peek()
        if c == '"':
            return self._string()
        if c == ":":
            return self._bytes()
        if c == "?":
            m = re.compile(r"\?[01]").match(self.s, self.i)
            if not m:
                raise _SFError("bad boolean")
            self.i = m.end()
            return m.group(0) == "?1"
        if c == "-" or c.isdigit():
            m = re.compile(r"-?[0-9]{1,15}(?![0-9.])").match(self.s, self.i)
            if not m:
                raise _SFError("bad integer")
            self.i = m.end()
            return int(m.group(0))
        m = re.compile(r"[A-Za-z*][!#$%&'*+.^_`|~0-9A-Za-z:/-]*").match(self.s, self.i)
        if not m:
            raise _SFError("bad item")
        self.i = m.end()
        return _Token(m.group(0))

    def _string(self):
        self.i += 1
        out = []
        while self.i < len(self.s):
            c = self.s[self.i]
            self.i += 1
            if c == "\\":
                if self._peek() not in ('"', "\\"):
                    raise _SFError("bad escape")
                out.append(self._peek())
                self.i += 1
            elif c == '"':
                return "".join(out)
            elif " " <= c <= "~":
                out.append(c)
            else:
                raise _SFError("bad string character")
        raise _SFError("unterminated string")

    def _bytes(self):
        m = re.compile(r":([A-Za-z0-9+/=]*):").match(self.s, self.i)
        if not m:
            raise _SFError("bad byte sequence")
        self.i = m.end()
        try:
            return base64.b64decode(m.group(1), validate=True)
        except ValueError:
            raise _SFError("bad base64") from None


def _field(headers, name):
    """All values of a header field, combined as RFC 9421 section 2.1 says
    (each trimmed, joined by ', '), or None if absent. Accepts Flask /
    Starlette headers (getlist) or a plain dict."""
    if hasattr(headers, "getlist"):
        values = headers.getlist(name)
    else:
        values = [v for k, v in headers.items() if k.lower() == name]
    if not values:
        return None
    return ", ".join(v.strip() for v in values)


def _member(headers, name, label):
    """The one dictionary member `label` of header `name`."""
    raw = _field(headers, name)
    if raw is None:
        raise _Refused(_MSG_INVALID)
    try:
        members = _SFParser(raw).dictionary()
    except _SFError:
        raise _Refused(_MSG_INVALID) from None
    found = [m for m in members if m[0] == label]
    if len(found) != 1:
        raise _Refused(_MSG_INVALID)
    return found[0]


# ---------------------------------------------------------------------------
# Keys

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(text):
    num = 0
    for ch in text:
        idx = _B58.find(ch)
        if idx < 0:
            raise ValueError("not base58btc")
        num = num * 58 + idx
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + body


def _b58encode(data):
    num = int.from_bytes(data, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _B58[rem] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def multikey_to_ed25519(value):
    """Decode an Ed25519 Multikey value (z + base58btc of 0xed01 + 32 bytes)
    into a public key. Refuses any other key type or a non-canonical form."""
    if not isinstance(value, str) or not value.startswith("z"):
        raise ValueError("not a base58btc multibase value")
    raw = _b58decode(value[1:])
    if len(raw) != 34 or raw[:2] != _ED25519_MULTICODEC:
        raise ValueError("not an Ed25519 Multikey")
    if "z" + _b58encode(raw) != value:
        raise ValueError("non-canonical Multikey")
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def ed25519_to_multikey(public_bytes):
    """The z… Multikey value of a 32-byte Ed25519 public key."""
    return "z" + _b58encode(_ED25519_MULTICODEC + bytes(public_bytes))


_DID_WEB_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")
_DID_WEB_HOST = re.compile(r"^[a-z0-9.-]+(:[0-9]{1,5})?$")


def did_web_location(did):
    """(origin, document URL) for a did:web DID, or ValueError. Only plain
    host[:port] and path segments are accepted; anything needing more than
    the port's %3A escape is refused rather than decoded."""
    if not did.startswith("did:web:"):
        raise ValueError("not did:web")
    parts = did[len("did:web:"):].split(":")
    host = parts[0].replace("%3A", ":").replace("%3a", ":")
    origin = f"https://{host}"
    if not _DID_WEB_HOST.match(host) or canonical_origin(origin) != origin:
        raise ValueError("did:web host is not a canonical origin")
    segments = parts[1:]
    if any(not _DID_WEB_SEGMENT.match(s) or s in (".", "..") for s in segments):
        raise ValueError("bad did:web path")
    path = "/" + "/".join(segments) + "/did.json" if segments else "/.well-known/did.json"
    return origin, origin + path


_doc_cache = safe_fetch.TTLCache(max_entries=256, ttl=DID_DOC_TTL, negative_ttl=30.0)


def _fetch_did_document(url):
    return _doc_cache.get_or_load(url, lambda: safe_fetch.fetch_json(url))


def clear_cache():
    _doc_cache.clear()


def _key_from_did_document(doc, did, keyid):
    """Spec 7.5 steps 2-5: the Ed25519 key of method `keyid` in `doc`."""
    if doc.get("id") != did:
        raise _Refused(_MSG_KEY)
    if doc.get("deactivated") is True:
        raise _Refused(_MSG_KEY)
    auth = doc.get("authentication")
    if not isinstance(auth, list):
        raise _Refused(_MSG_KEY)
    method = None
    for entry in auth:
        if entry == keyid:
            # A reference: the method must be defined in this document.
            vms = doc.get("verificationMethod")
            if isinstance(vms, list):
                found = [vm for vm in vms if isinstance(vm, dict) and vm.get("id") == keyid]
                if len(found) == 1:
                    method = found[0]
        elif isinstance(entry, dict) and entry.get("id") == keyid:
            method = entry
        if method is not None:
            break
    if method is None:
        raise _Refused(_MSG_KEY)
    if (method.get("controller") != did or method.get("type") != "Multikey"
            or "revoked" in method):
        raise _Refused(_MSG_KEY)
    try:
        return multikey_to_ed25519(method.get("publicKeyMultibase"))
    except ValueError:
        raise _Refused(_MSG_KEY) from None


def resolve_key(keyid, *, trust, issuers=(), key_users=True):
    """Spec 7.2 step 5 (and 7.5): the Ed25519 public key named by keyid, and
    the identity it gives. Shared with WebSocket authentication (spec 11.2).
    Returns (public_key, did, iss_or_None); raises _Refused."""
    if not isinstance(keyid, str) or keyid.count("#") != 1:
        raise _Refused(_MSG_INVALID)
    did, fragment = keyid.split("#")
    if not fragment:
        raise _Refused(_MSG_INVALID)
    if did.startswith("did:key:"):
        if fragment != did[len("did:key:"):]:
            raise _Refused(_MSG_INVALID)
        if not key_users:
            raise _Refused(_MSG_KEY_USERS, 403)
        try:
            return multikey_to_ed25519(fragment), did, None
        except ValueError:
            raise _Refused(_MSG_KEY) from None
    if did.startswith("did:web:"):
        try:
            origin, url = did_web_location(did)
        except ValueError:
            raise _Refused(_MSG_INVALID) from None
        # Issuer trust before any network request.
        if trust == "allowlist" and origin not in set(issuers):
            raise _Refused(_MSG_ISSUER)
        try:
            doc = _fetch_did_document(url)
        except FetchError:
            raise _Refused(_MSG_RESOLVE) from None
        return _key_from_did_document(doc, did, keyid), did, origin
    raise _Refused(_MSG_INVALID)


# ---------------------------------------------------------------------------
# Target URI

_LOOPBACK_ORIGIN = re.compile(r"^http://(127\.0\.0\.1|localhost|\[::1\]):[0-9]{1,5}$")


def _check_service_origin(origin):
    if canonical_origin(origin) == origin or _LOOPBACK_ORIGIN.match(origin or ""):
        return
    raise ValueError(f"service origin is not a canonical origin: {origin!r}")


def request_target(environ):
    """The path and query exactly as received, from a WSGI environ. Uses the
    server's raw request line (gunicorn RAW_URI, else REQUEST_URI); falls
    back to re-encoding PATH_INFO, which is right for ordinary paths. Never
    Flask's request.full_path, which adds a '?' even without a query."""
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if raw:
        return raw
    path = environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")
    # WSGI carries the decoded path as latin-1 text; re-encode its bytes.
    path = quote(path.encode("latin-1"), safe="/;=:@!$&'()*+,~")
    query = environ.get("QUERY_STRING", "")
    return path + ("?" + query if query else "")


# ---------------------------------------------------------------------------
# Verification

def is_signed_request(headers):
    """True if the request carries Signature-Input. Only for choosing which
    check to run; it proves nothing."""
    return _field(headers, "signature-input") is not None


def _check_digest(headers, body):
    raw = _field(headers, "content-digest")
    if raw is None:
        raise _Refused(_MSG_INVALID)
    try:
        members = _SFParser(raw).dictionary()
    except _SFError:
        raise _Refused(_MSG_INVALID) from None
    sha = [v for k, v, _, _ in members if k == "sha-256"]
    if len(sha) != 1 or not isinstance(sha[0], bytes):
        raise _Refused(_MSG_INVALID)
    if sha[0] != hashlib.sha256(body).digest():
        raise _Refused(_MSG_DIGEST)


def verify_signed_request(method, service_origin, path_and_query, headers,
                          body=b"", *, nonce_store, trust, issuers=(),
                          key_users=True, now=None):
    """Check a signed request per spec 7.2.

    method: the HTTP method as received (e.g. request.method).
    service_origin: this service's configured canonical origin (an admin
        setting, never the request's Host header). https, or http on
        loopback for a local service.
    path_and_query: the request target as received; see request_target().
    headers: the request headers (Flask/Starlette headers or a dict).
    body: the raw request body (bytes).
    nonce_store: an object with record(keyid, nonce, keep_until) -> bool,
        e.g. SqliteNonceStore.
    trust / issuers: issuer trust for did:web keys, exactly as for
        verify_service_token.
    key_users: False refuses did:key identities (spec 5, "key users").
    Returns (SignedIdentity, None) or (None, ({"error": ...}, status)), with
    status 401 (re-sign and retry once), 403 (final) or 503 (replay store
    down). Raises ValueError for a misconfigured service."""
    _check_service_origin(service_origin)
    if trust not in ("allowlist", "open"):
        raise ValueError("trust must be 'allowlist' or 'open'")
    if not isinstance(path_and_query, str) or not path_and_query.startswith("/"):
        return _fail(_MSG_INVALID)
    body = body or b""
    now = time.time() if now is None else now
    try:
        return _verify(method, service_origin, path_and_query, headers, body,
                       nonce_store, trust, issuers, key_users, now), None
    except _Refused as exc:
        return _fail(exc.message, exc.status)


def _verify(method, service_origin, path_and_query, headers, body,
            nonce_store, trust, issuers, key_users, now):
    # Step 1: one `clist` signature, every parameter exactly once, the
    # required covered components.
    _, components, param_list, raw_params = _member(headers, "signature-input", LABEL)
    _, signature, sig_params, _ = _member(headers, "signature", LABEL)
    if not isinstance(components, list) or not isinstance(signature, bytes) or sig_params:
        raise _Refused(_MSG_INVALID)

    names = [k for k, _ in param_list]
    if any(names.count(p) != 1 for p in _REQUIRED_PARAMS):
        raise _Refused(_MSG_INVALID)
    params = dict(param_list)
    created, expires = params["created"], params["expires"]
    nonce, keyid = params["nonce"], params["keyid"]
    for value in (created, expires):
        if not isinstance(value, int) or isinstance(value, bool):
            raise _Refused(_MSG_INVALID)
    for value in (nonce, keyid, params["alg"], params["tag"]):
        if not isinstance(value, str) or isinstance(value, _Token):
            raise _Refused(_MSG_INVALID)
    if params["alg"] != ALG or params["tag"] != TAG or not _NONCE.match(nonce):
        raise _Refused(_MSG_INVALID)

    covered = []
    for item, item_params in components:
        # Component names are sf-strings with no parameters (no ;sf, ;key…).
        if not isinstance(item, str) or isinstance(item, _Token) or item_params:
            raise _Refused(_MSG_INVALID)
        if item.startswith("@"):
            if item not in _DERIVED:
                raise _Refused(_MSG_INVALID)
        elif not _FIELD_NAME.match(item):
            raise _Refused(_MSG_INVALID)
        covered.append(item)
    if len(set(covered)) != len(covered) or any(d not in covered for d in _DERIVED):
        raise _Refused(_MSG_INVALID)
    if body and not {"content-digest", "content-type"} <= set(covered):
        raise _Refused(_MSG_INVALID)

    # Step 2: @target-uri from our configured origin, never Host.
    target_uri = service_origin + path_and_query

    # Step 3: times.
    if expires - created > MAX_WINDOW or expires < created or created > now + SKEW:
        raise _Refused(_MSG_INVALID)
    if expires < now - SKEW:
        raise _Refused(_MSG_EXPIRED)

    # Step 4: the body's digest, whenever one is sent or a body exists.
    if body or _field(headers, "content-digest") is not None:
        _check_digest(headers, body)

    # Build the signature base (RFC 9421 section 2.5).
    lines = []
    for name in covered:
        if name == "@method":
            value = method
        elif name == "@target-uri":
            value = target_uri
        else:
            value = _field(headers, name)
            if value is None:
                raise _Refused(_MSG_INVALID)
        if "\n" in value or "\r" in value:
            raise _Refused(_MSG_INVALID)
        lines.append(f'"{name}": {value}')
    lines.append(f'"@signature-params": {raw_params}')
    base = "\n".join(lines).encode("utf-8")

    # Step 5: the key from keyid, then the signature.
    public_key, did, iss = resolve_key(keyid, trust=trust, issuers=issuers,
                                       key_users=key_users)
    try:
        public_key.verify(signature, base)
    except InvalidSignature:
        raise _Refused(_MSG_INVALID) from None

    # Step 6: replay. Atomic, shared by every worker; fail closed.
    try:
        fresh = nonce_store.record(keyid, nonce, expires + SKEW)
    except Exception:
        raise _Refused(_MSG_NONCE_STORE, 503) from None
    if not fresh:
        raise _Refused(_MSG_REPLAY)

    # Step 7: the identity is the DID.
    if iss is None:
        username = did[len("did:key:"):][:12] + "…"
    else:
        username = did.rsplit(":", 1)[-1]
    return SignedIdentity(username, iss, did, keyid, tuple(covered), iss is None)


# ---------------------------------------------------------------------------
# Nonce stores

class SqliteNonceStore:
    """(keyid, nonce) replay store in a SQLite file. The primary key makes
    check-and-record one atomic INSERT, and every worker process that opens
    the same file shares it. Expired pairs are pruned at most once a minute
    per process."""

    PRUNE_EVERY = 60.0

    def __init__(self, path):
        self.path = path
        self._last_prune = 0.0
        self._lock = threading.Lock()
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS signature_nonces ("
                       " keyid TEXT NOT NULL, nonce TEXT NOT NULL,"
                       " keep_until INTEGER NOT NULL,"
                       " PRIMARY KEY (keyid, nonce))")
            db.execute("CREATE INDEX IF NOT EXISTS signature_nonces_keep"
                       " ON signature_nonces (keep_until)")

    def _connect(self):
        return sqlite3.connect(self.path, timeout=5.0, isolation_level=None)

    def record(self, keyid, nonce, keep_until):
        """True if the pair was new (and is now recorded), False if seen."""
        now = time.time()
        db = self._connect()
        try:
            with self._lock:
                prune = now - self._last_prune >= self.PRUNE_EVERY
                if prune:
                    self._last_prune = now
            if prune:
                db.execute("DELETE FROM signature_nonces WHERE keep_until < ?",
                           (int(now),))
            try:
                db.execute("INSERT INTO signature_nonces (keyid, nonce, keep_until)"
                           " VALUES (?, ?, ?)", (keyid, nonce, int(keep_until)))
            except sqlite3.IntegrityError:
                return False
            return True
        finally:
            db.close()


class MemoryNonceStore:
    """In-process replay store, for tests and single-process services only:
    it is not shared between worker processes, so a multi-worker service
    MUST NOT use it."""

    def __init__(self):
        self._seen = {}
        self._lock = threading.Lock()

    def record(self, keyid, nonce, keep_until):
        now = time.time()
        with self._lock:
            for key in [k for k, t in self._seen.items() if t < now]:
                del self._seen[key]
            if (keyid, nonce) in self._seen:
                return False
            self._seen[(keyid, nonce)] = keep_until
            return True
