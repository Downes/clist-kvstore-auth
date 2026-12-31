# Service-token validation (CList service-authentication spec, section 6.4:
# https://clist.mooc.ca/docs/service-authentication.md).
#
# A service token is a 600-second ES256 JWT with header typ "at+jwt", minted
# by an issuer (kvstore /auth/token) for exactly one service, named in a
# single-string `aud`. This module checks one, in the spec's order, and
# returns the same (Identity, None) | (None, (body, status)) shape as
# sync.verify_token(), so a service can use either.
#
# Usage in a Flask service:
#     if is_service_token(auth_header):
#         identity, err = verify_service_token(auth_header, SERVICE_ORIGIN,
#                                              trust="allowlist", issuers=ISSUERS)
#     else:
#         identity, err = verify_token(auth_header, KVSTORE_URL)   # session path
# On a 401 from the service-token path, send WWW_AUTHENTICATE as the
# WWW-Authenticate header (spec 11.1).
#
# client_id is checked for presence and type only: any client can claim any
# client_id, so services MUST NOT decide anything on it (spec 6.3).

import os
import time

import jwt

from . import issuer_keys
from .identity import Identity, qualified_id
from .safe_fetch import FetchError, canonical_origin

SERVICE_TOKEN_TYP = "at+jwt"
MAX_LIFETIME = 600
LEEWAY = 60
WWW_AUTHENTICATE = 'Bearer error="invalid_token"'

_STRING_CLAIMS = ("iss", "sub", "aud", "jti", "client_id")
_INT_CLAIMS = ("iat", "exp")

_MSG_INVALID = "Invalid service token."
_MSG_EXPIRED = "Service token expired."
_MSG_ISSUER = "Service token issuer is not trusted by this service."
_MSG_KEYS = "Service token issuer's keys could not be fetched."


def _bearer(authorization):
    if not authorization or not isinstance(authorization, str):
        return None
    parts = authorization.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None


def _header(token):
    try:
        return jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        return None


def is_service_token(authorization):
    """True if the Bearer token's (unverified) header says typ at+jwt. Only
    for choosing which check to run; it proves nothing."""
    token = _bearer(authorization)
    if not token or token.count(".") != 2:
        return False
    header = _header(token)
    return bool(header) and header.get("typ") == SERVICE_TOKEN_TYP


def trusted_issuers():
    """The service's issuer allowlist: ALLOWED_KVSTORE_URLS (comma-separated),
    else KVSTORE_URL, the same variables is_admin() reads. Entries that are not
    canonical https origins are dropped rather than repaired, so a typo
    narrows trust instead of widening it; the service should log or show
    what is left."""
    raw = os.environ.get("ALLOWED_KVSTORE_URLS") or os.environ.get("KVSTORE_URL", "")
    issuers = []
    for entry in raw.split(","):
        origin = canonical_origin(entry.strip())
        if origin and origin not in issuers:
            issuers.append(origin)
    return tuple(issuers)


def _fail(message):
    return None, ({"error": message}, 401)


def verify_service_token(authorization, service_origin, *, trust, issuers=(),
                         now=None):
    """Check a service token per spec 6.4.

    service_origin: this service's configured canonical origin (an admin
        setting, never the request's Host header).
    trust: "allowlist" (only `issuers`; others refused without any network
        request) or "open" (any issuer that passes the checks).
    issuers: canonical origins trusted in allowlist mode.
    Returns (Identity, None) or (None, ({"error": ...}, 401)).
    Raises ValueError for a misconfigured service_origin or trust value."""
    if canonical_origin(service_origin) != service_origin:
        raise ValueError(f"service origin is not a canonical https origin: {service_origin!r}")
    if trust not in ("allowlist", "open"):
        raise ValueError("trust must be 'allowlist' or 'open'")

    token = _bearer(authorization)
    if not token or token.count(".") != 2:
        return _fail(_MSG_INVALID)

    # Step 1: header, untrusted. Exactly at+jwt and ES256; never `none` or
    # any other algorithm, whatever key might be at hand.
    header = _header(token)
    if not header or header.get("typ") != SERVICE_TOKEN_TYP or header.get("alg") != "ES256":
        return _fail(_MSG_INVALID)

    # Step 2: iss, unverified, must be a canonical origin.
    try:
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return _fail(_MSG_INVALID)
    iss = unverified.get("iss")
    if canonical_origin(iss) != iss:
        return _fail(_MSG_INVALID)

    # Step 3: issuer trust, before any network request.
    if trust == "allowlist" and iss not in set(issuers):
        return _fail(_MSG_ISSUER)

    # Steps 4-5: keys via the issuer's metadata (safe fetcher), then the
    # signature with the key named by kid. jku/x5u/jwk headers are ignored.
    try:
        key = issuer_keys.signing_key("service", iss, header.get("kid"))
    except FetchError:
        return _fail(_MSG_KEYS)
    except issuer_keys.UnknownKey:
        return _fail(_MSG_INVALID)

    now = time.time() if now is None else now
    try:
        payload = jwt.decode(
            token, key, algorithms=["ES256"],
            audience=service_origin, issuer=iss, leeway=LEEWAY,
            options={"require": list(_STRING_CLAIMS + _INT_CLAIMS),
                     "strict_aud": True,
                     "verify_exp": False, "verify_iat": False, "verify_nbf": False},
        )
    except jwt.PyJWTError:
        return _fail(_MSG_INVALID)

    # Step 6: every claim with its type; aud a single string equal to us.
    for name in _STRING_CLAIMS:
        if not isinstance(payload.get(name), str) or not payload[name]:
            return _fail(_MSG_INVALID)
    for name in _INT_CLAIMS:
        value = payload.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            return _fail(_MSG_INVALID)
    if payload["aud"] != service_origin or payload["iss"] != iss:
        return _fail(_MSG_INVALID)

    # Step 7: times, with at most 60 s of skew, and no token living longer
    # than 600 s.
    iat, exp = payload["iat"], payload["exp"]
    if iat > now + LEEWAY or exp - iat > MAX_LIFETIME or exp <= iat:
        return _fail(_MSG_INVALID)
    if exp <= now - LEEWAY:
        return _fail(_MSG_EXPIRED)

    # Step 8: the identity is the did:web form of (iss, sub).
    sub = payload["sub"]
    return Identity(sub, iss, qualified_id(iss, sub)), None
