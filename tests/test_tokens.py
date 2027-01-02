# Tests for service-token validation (spec 6.4), the session-token path's
# key fetching, and the safe fetcher's refusals (spec 8). No network: the
# key fetcher and DNS resolver are replaced with fakes.
#
# Run (any image with PyJWT[crypto] and requests, e.g. pastebin's):
#   docker run --rm -v /srv/shared/clist-kvstore-auth:/pkg:ro -w /pkg \
#     -e PYTHONDONTWRITEBYTECODE=1 pastebin-pastebin python -m unittest discover -s tests

import json
import socket
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

from clist_kvstore_auth import issuer_keys, safe_fetch, service_token, sync
from clist_kvstore_auth.safe_fetch import FetchError

ISS = "https://kvstore.example.org"
SERVICE = "https://pastebin.example.org"
KID = "k1"


def _keypair(kid=KID):
    private = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(ECAlgorithm.to_jwk(private.public_key()))
    jwk["kid"] = kid
    return private, jwk


class FakeIssuers:
    """Stands in for issuer_keys.fetch: serves metadata and JWKS per URL,
    and records every URL requested."""

    def __init__(self):
        self.docs = {}
        self.requested = []

    def add_issuer(self, iss, jwks, metadata=None):
        self.docs[f"{iss}/.well-known/jwks.json"] = jwks
        self.docs[f"{iss}/.well-known/oauth-authorization-server"] = metadata or {
            "issuer": iss,
            "jwks_uri": f"{iss}/.well-known/jwks.json",
            "token_endpoint": f"{iss}/auth/token",
        }

    def __call__(self, url):
        self.requested.append(url)
        if url not in self.docs:
            raise FetchError("not found")
        return self.docs[url]


class Base(unittest.TestCase):
    def setUp(self):
        issuer_keys.clear_cache()
        self.private, self.jwk = _keypair()
        self.fake = FakeIssuers()
        self.fake.add_issuer(ISS, {"keys": [self.jwk]})
        self._orig_fetch = issuer_keys.fetch
        issuer_keys.fetch = self.fake

    def tearDown(self):
        issuer_keys.fetch = self._orig_fetch
        issuer_keys.clear_cache()

    def service_token(self, claims=None, headers=None, key=None, drop=(), now=None):
        now = int(time.time()) if now is None else now
        body = {"iss": ISS, "sub": "alice", "aud": SERVICE, "iat": now,
                "exp": now + 600, "jti": "j1", "client_id": "clist"}
        body.update(claims or {})
        for name in drop:
            body.pop(name, None)
        hdr = {"kid": KID, "typ": "at+jwt"}
        hdr.update(headers or {})
        return jwt.encode(body, key or self.private, algorithm="ES256", headers=hdr)

    def check(self, token, trust="allowlist", issuers=(ISS,), service=SERVICE):
        return service_token.verify_service_token(
            f"Bearer {token}", service, trust=trust, issuers=issuers)

    def assertRefused(self, token, **kw):
        identity, err = self.check(token, **kw)
        self.assertIsNone(identity)
        self.assertEqual(err[1], 401)
        return err[0]["error"]


class ServiceTokenAccepted(Base):
    def test_valid_token(self):
        identity, err = self.check(self.service_token())
        self.assertIsNone(err)
        self.assertEqual(identity.username, "alice")
        self.assertEqual(identity.iss, ISS)
        self.assertEqual(identity.qualified_id, "did:web:kvstore.example.org:users:alice")

    def test_keys_come_from_metadata_jwks_uri(self):
        self.check(self.service_token())
        self.assertEqual(self.fake.requested, [
            f"{ISS}/.well-known/oauth-authorization-server",
            f"{ISS}/.well-known/jwks.json"])

    def test_keys_are_cached(self):
        self.check(self.service_token())
        self.check(self.service_token())
        self.assertEqual(len(self.fake.requested), 2)

    def test_open_trust_accepts_unlisted_issuer(self):
        identity, err = self.check(self.service_token(), trust="open", issuers=())
        self.assertIsNone(err)

    def test_clock_skew_within_60s(self):
        now = int(time.time())
        identity, err = self.check(self.service_token(now=now + 50))
        self.assertIsNone(err)
        identity, err = self.check(self.service_token(now=now - 640))
        self.assertIsNone(err)

    def test_is_service_token(self):
        self.assertTrue(service_token.is_service_token(f"Bearer {self.service_token()}"))
        session = jwt.encode({"iss": ISS, "sub": "a"}, self.private, algorithm="ES256",
                             headers={"kid": KID})
        self.assertFalse(service_token.is_service_token(f"Bearer {session}"))
        self.assertFalse(service_token.is_service_token("Bearer alice:abc123"))
        self.assertFalse(service_token.is_service_token(None))


class ServiceTokenRefused(Base):
    # Header (step 1)
    def test_wrong_typ(self):
        self.assertRefused(self.service_token(headers={"typ": "JWT"}))

    def test_missing_typ(self):
        token = jwt.encode({"iss": ISS, "sub": "a", "aud": SERVICE}, self.private,
                           algorithm="ES256", headers={"kid": KID})
        self.assertRefused(token)

    def test_alg_none(self):
        now = int(time.time())
        token = jwt.encode({"iss": ISS, "sub": "alice", "aud": SERVICE, "iat": now,
                            "exp": now + 600, "jti": "j", "client_id": "c"},
                           None, algorithm="none", headers={"kid": KID, "typ": "at+jwt"})
        self.assertRefused(token)
        self.assertEqual(self.fake.requested, [])

    def test_alg_hs256_with_public_key_as_secret(self):
        # Built by hand: PyJWT itself refuses to sign with a JWK-looking secret.
        import base64, hashlib, hmac
        def b64(raw):
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        now = int(time.time())
        head = b64(json.dumps({"alg": "HS256", "typ": "at+jwt", "kid": KID}).encode())
        body = b64(json.dumps({"iss": ISS, "sub": "alice", "aud": SERVICE, "iat": now,
                               "exp": now + 600, "jti": "j", "client_id": "c"}).encode())
        secret = json.dumps(self.jwk).encode()
        sig = b64(hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest())
        self.assertRefused(f"{head}.{body}.{sig}")
        self.assertEqual(self.fake.requested, [])

    def test_jku_header_ignored(self):
        other_private, other_jwk = _keypair()
        self.fake.docs["https://evil.example.net/jwks.json"] = {"keys": [other_jwk]}
        token = self.service_token(key=other_private,
                                   headers={"jku": "https://evil.example.net/jwks.json"})
        self.assertRefused(token)
        self.assertNotIn("https://evil.example.net/jwks.json", self.fake.requested)

    # Issuer (steps 2-3)
    def test_non_canonical_iss(self):
        for iss in (ISS + "/", "http://kvstore.example.org", ISS + "/x",
                    "https://KVSTORE.example.org", ISS + ":443"):
            with self.subTest(iss=iss):
                self.assertRefused(self.service_token(claims={"iss": iss}),
                                   issuers=(ISS, iss))

    def test_unlisted_issuer_refused_without_fetch(self):
        other = "https://other.example.net"
        err = self.assertRefused(self.service_token(claims={"iss": other}))
        self.assertIn("not trusted", err)
        self.assertEqual(self.fake.requested, [])

    # Metadata (step 4)
    def test_metadata_issuer_mismatch(self):
        self.fake.add_issuer(ISS, {"keys": [self.jwk]}, metadata={
            "issuer": "https://elsewhere.example.net",
            "jwks_uri": f"{ISS}/.well-known/jwks.json"})
        self.assertRefused(self.service_token())

    def test_jwks_uri_on_another_origin(self):
        self.fake.docs["https://keys.example.net/jwks.json"] = {"keys": [self.jwk]}
        self.fake.add_issuer(ISS, {"keys": [self.jwk]}, metadata={
            "issuer": ISS, "jwks_uri": "https://keys.example.net/jwks.json"})
        self.assertRefused(self.service_token())
        self.assertNotIn("https://keys.example.net/jwks.json", self.fake.requested)

    def test_metadata_unreachable(self):
        del self.fake.docs[f"{ISS}/.well-known/oauth-authorization-server"]
        err = self.assertRefused(self.service_token())
        self.assertIn("could not be fetched", err)

    def test_failure_is_cached_briefly(self):
        del self.fake.docs[f"{ISS}/.well-known/oauth-authorization-server"]
        self.assertRefused(self.service_token())
        self.assertRefused(self.service_token())
        self.assertEqual(len(self.fake.requested), 1)

    # Signature (step 5)
    def test_signed_by_another_key_same_kid(self):
        other_private, _ = _keypair()
        self.assertRefused(self.service_token(key=other_private))

    def test_unknown_kid(self):
        self.assertRefused(self.service_token(headers={"kid": "nope"}))

    def test_unknown_kid_refetches_at_most_once_a_minute(self):
        for _ in range(3):
            self.assertRefused(self.service_token(headers={"kid": "nope"}))
        self.assertEqual(len(self.fake.requested), 2)

    def test_tampered_payload(self):
        token = self.service_token()
        head, _, sig = token.split(".")
        other = self.service_token(claims={"sub": "mallory"}).split(".")[1]
        self.assertRefused(f"{head}.{other}.{sig}")

    # Claims (step 6)
    def test_wrong_aud(self):
        self.assertRefused(self.service_token(claims={"aud": "https://survey.example.org"}))

    def test_aud_list_even_if_it_contains_us(self):
        self.assertRefused(self.service_token(claims={"aud": [SERVICE]}))

    def test_aud_with_trailing_slash(self):
        self.assertRefused(self.service_token(claims={"aud": SERVICE + "/"}))

    def test_each_required_claim_missing(self):
        for name in ("iss", "sub", "aud", "iat", "exp", "jti", "client_id"):
            with self.subTest(claim=name):
                self.assertRefused(self.service_token(drop=(name,)))

    def test_wrong_claim_types(self):
        now = int(time.time())
        for claims in ({"sub": 5}, {"jti": 1}, {"client_id": ["clist"]},
                       {"iat": float(now), "exp": now + 600},
                       {"iat": str(now)}, {"exp": True}, {"sub": ""}):
            with self.subTest(claims=claims):
                self.assertRefused(self.service_token(claims=claims))

    # Times (step 7)
    def test_expired(self):
        err = self.assertRefused(self.service_token(now=int(time.time()) - 700))
        self.assertIn("expired", err)

    def test_iat_in_future(self):
        self.assertRefused(self.service_token(now=int(time.time()) + 120))

    def test_lifetime_over_600(self):
        now = int(time.time())
        self.assertRefused(self.service_token(claims={"exp": now + 601}))

    def test_session_token_is_not_a_service_token(self):
        now = int(time.time())
        session = jwt.encode({"iss": ISS, "sub": "alice", "iat": now, "exp": now + 3600},
                             self.private, algorithm="ES256", headers={"kid": KID})
        self.assertRefused(session)

    # Misc
    def test_missing_or_malformed_header(self):
        for auth in (None, "", "Bearer", "Basic abc", "Bearer a.b", "Bearer a.b.c"):
            with self.subTest(auth=auth):
                identity, err = service_token.verify_service_token(
                    auth, SERVICE, trust="allowlist", issuers=(ISS,))
                self.assertIsNone(identity)
                self.assertEqual(err[1], 401)

    def test_misconfigured_service_origin_raises(self):
        with self.assertRaises(ValueError):
            service_token.verify_service_token("Bearer x", SERVICE + "/", trust="allowlist")
        with self.assertRaises(ValueError):
            service_token.verify_service_token("Bearer x", SERVICE, trust="maybe")


class SessionPath(Base):
    def session_token(self, claims=None, headers=None, key=None):
        now = int(time.time())
        body = {"iss": ISS, "sub": "alice", "iat": now, "exp": now + 3600}
        body.update(claims or {})
        hdr = {"kid": KID}
        hdr.update(headers or {})
        return jwt.encode(body, key or self.private, algorithm="ES256", headers=hdr)

    def test_session_token_still_accepted(self):
        identity, err = sync.verify_token(f"Bearer {self.session_token()}", ISS)
        self.assertIsNone(err)
        self.assertEqual(identity.qualified_id, "did:web:kvstore.example.org:users:alice")
        self.assertEqual(self.fake.requested, [f"{ISS}/.well-known/jwks.json"])

    def test_non_canonical_iss_refused_without_fetch(self):
        for iss in ("http://kvstore:5000", "http://127.0.0.1", ISS + "/",
                    "https://169.254.169.254/latest"):
            with self.subTest(iss=iss):
                identity, err = sync.verify_token(
                    f"Bearer {self.session_token(claims={'iss': iss})}", ISS)
                self.assertIsNone(identity)
        self.assertEqual(self.fake.requested, [])

    def test_service_token_refused_on_session_path(self):
        token = self.service_token()
        identity, err = sync.verify_token(f"Bearer {token}", ISS)
        self.assertIsNone(identity)
        self.assertEqual(err[1], 401)

    def test_unknown_kid_message(self):
        identity, err = sync.verify_token(
            f"Bearer {self.session_token(headers={'kid': 'gone'})}", ISS)
        self.assertIn("log out and log back in", err[0]["error"])

    def test_unreachable_issuer_message(self):
        token = self.session_token(claims={"iss": "https://down.example.net"})
        identity, err = sync.verify_token(f"Bearer {token}", ISS)
        self.assertEqual(err[1], 401)
        self.assertIn("could not be reached", err[0]["error"])

    def test_identity_still_importable_from_sync(self):
        self.assertIs(sync.Identity, service_token.Identity)


class SafeFetchRefusals(unittest.TestCase):
    def setUp(self):
        self._orig = safe_fetch._resolve

    def tearDown(self):
        safe_fetch._resolve = self._orig

    def resolve_to(self, *addrs):
        def fake(host, port, type=0):
            return [(socket.AF_INET6 if ":" in a else socket.AF_INET,
                     socket.SOCK_STREAM, 6, "", (a, port)) for a in addrs]
        safe_fetch._resolve = fake

    def test_non_https(self):
        for url in ("http://kvstore.example.org/x", "ftp://x/y", "file:///etc/passwd",
                    "https://user:pw@kvstore.example.org/x"):
            with self.subTest(url=url), self.assertRaises(FetchError):
                safe_fetch.fetch_json(url)

    def test_non_public_addresses(self):
        for addr in ("127.0.0.1", "10.0.0.5", "172.18.0.2", "192.168.1.1",
                     "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1",
                     "fe80::1", "::ffff:127.0.0.1", "2002:7f00:1::1", "224.0.0.1"):
            with self.subTest(addr=addr):
                self.resolve_to(addr)
                with self.assertRaises(FetchError):
                    safe_fetch.fetch_json("https://kvstore.example.org/.well-known/jwks.json")

    def test_mixed_public_and_private_refused(self):
        self.resolve_to("93.184.216.34", "10.0.0.5")
        with self.assertRaises(FetchError):
            safe_fetch.fetch_json("https://kvstore.example.org/.well-known/jwks.json")

    def test_ip_literal_private(self):
        safe_fetch._resolve = self._orig
        with self.assertRaises(FetchError):
            safe_fetch.fetch_json("https://127.0.0.1/.well-known/jwks.json")

    def test_public_address_check(self):
        self.assertTrue(safe_fetch.is_public_address("158.69.209.43"))
        self.assertTrue(safe_fetch.is_public_address("2606:4700::1111"))
        self.assertFalse(safe_fetch.is_public_address("not-an-ip"))

    def test_canonical_origin(self):
        good = ("https://a.example", "https://a.example:8443")
        bad = ("https://a.example/", "https://A.example", "https://a.example:443",
               "http://a.example", "https://a.example?x", "https://a.example#f",
               "https://u@a.example", "https://a.example:99999", None, 5, "",
               "https://a.example%2F", "https://a%2ea.example", "https://a_b.example",
               "https://a example")
        for v in good:
            self.assertEqual(safe_fetch.canonical_origin(v), v)
        for v in bad:
            with self.subTest(v=v):
                self.assertIsNone(safe_fetch.canonical_origin(v))


class CacheBounds(unittest.TestCase):
    def test_lru_eviction(self):
        cache = safe_fetch.TTLCache(max_entries=3)
        for i in range(10):
            cache.get_or_load(i, lambda i=i: i)
        self.assertEqual(len(cache._data), 3)
        self.assertEqual(list(cache._data), [7, 8, 9])


class TrustedIssuers(unittest.TestCase):
    """The allowlist comes from ALLOWED_KVSTORE_URLS, else KVSTORE_URL; bad
    entries are dropped, never repaired."""

    def _with_env(self, **env):
        from unittest import mock
        keys = {"ALLOWED_KVSTORE_URLS": "", "KVSTORE_URL": ""}
        keys.update(env)
        return mock.patch.dict("os.environ", keys)

    def test_allowed_list_wins(self):
        with self._with_env(ALLOWED_KVSTORE_URLS="https://a.example, https://b.example",
                            KVSTORE_URL="https://c.example"):
            self.assertEqual(service_token.trusted_issuers(),
                             ("https://a.example", "https://b.example"))

    def test_falls_back_to_kvstore_url(self):
        with self._with_env(KVSTORE_URL="https://c.example"):
            self.assertEqual(service_token.trusted_issuers(), ("https://c.example",))

    def test_non_canonical_entries_dropped(self):
        with self._with_env(ALLOWED_KVSTORE_URLS=
                            "http://a.example,https://b.example/,https://C.example,"
                            "https://d.example,https://d.example,"):
            self.assertEqual(service_token.trusted_issuers(), ("https://d.example",))

    def test_empty(self):
        with self._with_env():
            self.assertEqual(service_token.trusted_issuers(), ())


if __name__ == "__main__":
    unittest.main()
