# Finding an issuer's signing key, for both kinds of token, through the safe
# fetcher (spec section 8). Keys are cached per issuer; a token naming a kid
# the cached set doesn't have triggers at most one refetch a minute, so key
# rotation works without letting junk tokens force a fetch on every request.

from urllib.parse import urlsplit

import jwt

from . import safe_fetch
from .safe_fetch import FetchError, TTLCache, canonical_origin

KID_REFRESH_AFTER = 60.0

_cache = TTLCache()

# Replaced in tests; same contract as safe_fetch.fetch_json.
fetch = safe_fetch.fetch_json


def _origin_of(url):
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    return f"https://{parts.hostname}" + (f":{port}" if port and port != 443 else "")


def _load_session_jwks(iss):
    # Session tokens: the issuer's own jwks.json at the fixed path, as
    # kvstore has always published it.
    return fetch(f"{iss}/.well-known/jwks.json")


def _load_service_jwks(iss):
    # Service tokens (spec 6.4 step 4): RFC 8414 metadata first. Its issuer
    # must be exactly iss, and jwks_uri must be on the issuer's own origin —
    # the metadata never sends us to another site for keys.
    meta = fetch(f"{iss}/.well-known/oauth-authorization-server")
    if meta.get("issuer") != iss:
        raise FetchError("metadata issuer does not match token issuer")
    jwks_uri = meta.get("jwks_uri")
    if not isinstance(jwks_uri, str) or _origin_of(jwks_uri) != iss:
        raise FetchError("jwks_uri is missing or not on the issuer's origin")
    return fetch(jwks_uri)


_LOADERS = {"session": _load_session_jwks, "service": _load_service_jwks}


def _find(jwks, kid):
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        return None
    for jwk in keys:
        if not isinstance(jwk, dict) or jwk.get("kid") != kid:
            continue
        if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            continue
        try:
            return jwt.PyJWK(jwk, algorithm="ES256").key
        except jwt.PyJWTError:
            return None
    return None


class UnknownKey(Exception):
    """The issuer's keys were fetched but none matches the token's kid."""


def signing_key(kind, iss, kid):
    """Public key for (iss, kid). kind is "session" or "service".
    Raises FetchError if the keys can't be fetched, UnknownKey if no key
    matches. iss must already be checked as a canonical origin."""
    if canonical_origin(iss) != iss:
        raise FetchError("issuer is not a canonical https origin")
    if not isinstance(kid, str) or not kid:
        raise UnknownKey()
    loader = _LOADERS[kind]
    cache_key = (kind, iss)
    jwks = _cache.get_or_load(cache_key, lambda: loader(iss))
    key = _find(jwks, kid)
    if key is None:
        jwks = _cache.get_or_load(cache_key, lambda: loader(iss),
                                  max_age=KID_REFRESH_AFTER)
        key = _find(jwks, kid)
    if key is None:
        raise UnknownKey()
    return key


def clear_cache():
    _cache.clear()
