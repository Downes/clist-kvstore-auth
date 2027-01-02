# Tests for signed-request verification (spec 7.2, 7.5). No network: did:web
# documents come from a fake fetcher. Keys are the spec's Appendix A values,
# so the did:key encoding is checked against published vectors.
#
# Run (any image with PyJWT[crypto], e.g. pastebin's):
#   docker run --rm -v /srv/shared/clist-kvstore-auth:/pkg:ro -w /pkg \
#     -e PYTHONDONTWRITEBYTECODE=1 pastebin-pastebin python -m unittest discover -s tests

import base64
import hashlib
import os
import tempfile
import threading
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from clist_kvstore_auth import safe_fetch, signed_request as sr
from clist_kvstore_auth.safe_fetch import FetchError

SERVICE = "https://survey.example.org"
# Appendix A, https://survey.example.org generation 0.
SEED0 = bytes.fromhex("990d26fbf164c6225172337f7ead73f3df1340e7540ff9fd12845bab6f5d1e13")
DID0 = "did:key:z6MkqwMZbqxJE3sYKR6B6UUVJzL6JiUQ2c3pvxu7si3JCAc1"
KEYID0 = DID0 + "#" + DID0[len("did:key:"):]
# Appendix A, generation 1: a different key.
SEED1 = bytes.fromhex("4135d23e11875f7828307daa0e0e8ffdf62ba14339c11d4dec30d2b62a0f9623")

ISS = "https://kvstore.example.org"
WEB_DID = "did:web:kvstore.example.org:users:alice"
WEB_KEYID = WEB_DID + "#key-1"
WEB_URL = "https://kvstore.example.org/users/alice/did.json"


def _key(seed):
    return Ed25519PrivateKey.from_private_bytes(seed)


def _pub_bytes(private):
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _nonce():
    return base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode()


def sign(private, keyid, method="POST", target="/api/items?x=1", body=b'{"a":1}',
         content_type="application/json", now=None, window=60, extra=None,
         params=None, components=None, nonce=None, origin=SERVICE):
    """Build headers for a signed request, the way a client would."""
    now = int(time.time()) if now is None else now
    headers = {}
    if components is None:
        components = ["@method", "@target-uri"]
        if body:
            components += ["content-digest", "content-type"]
    if body or "content-digest" in components:
        digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
        headers["Content-Digest"] = f"sha-256=:{digest}:"
    if content_type:
        headers["Content-Type"] = content_type
    headers.update(extra or {})
    if params is None:
        params = (f';created={now};expires={now + window};nonce="{nonce or _nonce()}"'
                  f';keyid="{keyid}";alg="ed25519";tag="clist-v1"')
    sig_params = "(" + " ".join(f'"{c}"' for c in components) + ")" + params
    lines = []
    for c in components:
        if c == "@method":
            lines.append(f'"@method": {method}')
        elif c == "@target-uri":
            lines.append(f'"@target-uri": {origin}{target}')
        else:
            value = next(v for k, v in headers.items() if k.lower() == c)
            lines.append(f'"{c}": {value}')
    lines.append(f'"@signature-params": {sig_params}')
    signature = private.sign("\n".join(lines).encode())
    headers["Signature-Input"] = f"clist={sig_params}"
    headers["Signature"] = f"clist=:{base64.b64encode(signature).decode()}:"
    return headers


class FakeDocs:
    def __init__(self):
        self.docs = {}
        self.requested = []

    def fetch(self, url, **_):
        self.requested.append(url)
        if url not in self.docs:
            raise FetchError("HTTP 404")
        return self.docs[url]


def web_doc(multikey, **changes):
    method = {"id": WEB_KEYID, "type": "Multikey", "controller": WEB_DID,
              "publicKeyMultibase": multikey}
    method.update(changes.pop("method", {}))
    doc = {"@context": ["https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1"],
           "id": WEB_DID, "verificationMethod": [method],
           "authentication": [WEB_KEYID]}
    doc.update(changes)
    return doc


class Base(unittest.TestCase):
    def setUp(self):
        self.k0 = _key(SEED0)
        self.k1 = _key(SEED1)
        self.store = sr.MemoryNonceStore()
        self.fake = FakeDocs()
        self._orig_fetch = safe_fetch.fetch_json
        safe_fetch.fetch_json = self.fake.fetch
        sr.clear_cache()

    def tearDown(self):
        safe_fetch.fetch_json = self._orig_fetch
        sr.clear_cache()

    def verify(self, headers, method="POST", target="/api/items?x=1", body=b'{"a":1}',
               **kw):
        kw.setdefault("trust", "allowlist")
        kw.setdefault("issuers", (ISS,))
        kw.setdefault("nonce_store", self.store)
        return sr.verify_signed_request(method, SERVICE, target, headers, body, **kw)

    def assertRefused(self, result, status=401, msg=None):
        identity, err = result
        self.assertIsNone(identity, msg)
        self.assertEqual(err[1], status, (msg, err))
        return err[0]["error"]


class KeyEncoding(unittest.TestCase):
    def test_appendix_a_did_key(self):
        self.assertEqual("did:key:" + sr.ed25519_to_multikey(_pub_bytes(_key(SEED0))), DID0)

    def test_multikey_round_trip(self):
        pub = sr.multikey_to_ed25519(DID0[len("did:key:"):])
        self.assertEqual(_pub_bytes(_key(SEED0)), pub.public_bytes(Encoding.Raw, PublicFormat.Raw))

    def test_refuses_other_key_types(self):
        # 0x1200 = p256-pub multicodec prefix, 33 bytes
        other = "z" + sr._b58encode(b"\x80\x24" + b"\x02" * 33)
        with self.assertRaises(ValueError):
            sr.multikey_to_ed25519(other)
        with self.assertRaises(ValueError):
            sr.multikey_to_ed25519("u" + "A" * 40)

    def test_did_web_location(self):
        self.assertEqual(sr.did_web_location(WEB_DID), (ISS, WEB_URL))
        self.assertEqual(sr.did_web_location("did:web:example.org"),
                         ("https://example.org", "https://example.org/.well-known/did.json"))
        self.assertEqual(sr.did_web_location("did:web:example.org%3A8443:u")[1],
                         "https://example.org:8443/u/did.json")
        for bad in ("did:web:Example.org", "did:web:example.org:..",
                    "did:web:example.org:a%2Fb", "did:web:example.org%2F:x",
                    "did:web:user@example.org"):
            with self.assertRaises(ValueError, msg=bad):
                sr.did_web_location(bad)


class SignatureBase(Base):
    def test_literal_signature_base(self):
        """The base is checked against a string written out by hand, not one
        built by the same code, so a base-construction bug can't hide."""
        now = int(time.time())
        body = b'{"hello": "world"}'
        digest = "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
        self.assertEqual(f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode()}:",
                         digest)
        params = (f'("@method" "@target-uri" "content-digest" "content-type")'
                  f';created={now};expires={now + 30};nonce="AAAAAAAAAAAAAAAAAAAAAA"'
                  f';keyid="{KEYID0}";alg="ed25519";tag="clist-v1"')
        base = ('"@method": PUT\n'
                '"@target-uri": https://survey.example.org/s/1?a=b%20c\n'
                f'"content-digest": {digest}\n'
                '"content-type": application/json\n'
                f'"@signature-params": {params}')
        sig = base64.b64encode(self.k0.sign(base.encode())).decode()
        headers = {"Content-Type": "application/json", "Content-Digest": digest,
                   "Signature-Input": f"clist={params}", "Signature": f"clist=:{sig}:"}
        identity, err = self.verify(headers, method="PUT", target="/s/1?a=b%20c", body=body)
        self.assertIsNone(err)
        self.assertEqual(identity.qualified_id, DID0)


class Valid(Base):
    def test_did_key(self):
        identity, err = self.verify(sign(self.k0, KEYID0))
        self.assertIsNone(err)
        self.assertEqual(identity.qualified_id, DID0)
        self.assertEqual(identity.keyid, KEYID0)
        self.assertIsNone(identity.iss)
        self.assertTrue(identity.key_user)
        self.assertEqual(identity.covered,
                         ("@method", "@target-uri", "content-digest", "content-type"))
        self.assertEqual(self.fake.requested, [])

    def test_get_without_body(self):
        headers = sign(self.k0, KEYID0, method="GET", body=b"", content_type=None)
        identity, err = self.verify(headers, method="GET", body=b"")
        self.assertIsNone(err)

    def test_other_signatures_ignored(self):
        headers = sign(self.k0, KEYID0)
        headers["Signature-Input"] = 'proxy=("@method");created=1, ' + headers["Signature-Input"]
        headers["Signature"] = "proxy=:AAAA:, " + headers["Signature"]
        self.assertIsNone(self.verify(headers)[1])

    def test_header_lists_as_getlist(self):
        class H:
            def __init__(self, d):
                self.d = d

            def getlist(self, name):
                return [v for k, v in self.d.items() if k.lower() == name]
        self.assertIsNone(self.verify(H(sign(self.k0, KEYID0)))[1])

    def test_extra_covered_header_reported(self):
        headers = sign(self.k0, KEYID0, extra={"X-Target-Id": "42"},
                       components=["@method", "@target-uri", "content-digest",
                                   "content-type", "x-target-id"])
        identity, err = self.verify(headers)
        self.assertIsNone(err)
        self.assertIn("x-target-id", identity.covered)

    def test_skew_within_60s(self):
        now = int(time.time())
        self.assertIsNone(self.verify(sign(self.k0, KEYID0, now=now + 50))[1])
        self.assertIsNone(self.verify(sign(self.k0, KEYID0, now=now - 110))[1])

    def test_loopback_service_origin(self):
        origin = "http://127.0.0.1:8787"
        headers = sign(self.k0, KEYID0, origin=origin)
        identity, err = sr.verify_signed_request("POST", origin, "/api/items?x=1", headers,
                                                 b'{"a":1}', nonce_store=self.store,
                                                 trust="allowlist", issuers=())
        self.assertIsNone(err)

    def test_is_signed_request(self):
        self.assertTrue(sr.is_signed_request(sign(self.k0, KEYID0)))
        self.assertFalse(sr.is_signed_request({"Authorization": "Bearer x"}))


class Refused(Base):
    def test_unsigned(self):
        self.assertRefused(self.verify({}))

    def test_wrong_key(self):
        self.assertRefused(self.verify(sign(self.k1, KEYID0)))

    def test_tampered_method(self):
        self.assertRefused(self.verify(sign(self.k0, KEYID0), method="PUT"))

    def test_tampered_path(self):
        self.assertRefused(self.verify(sign(self.k0, KEYID0), target="/api/items?x=2"))

    def test_signed_for_another_origin(self):
        self.assertRefused(self.verify(sign(self.k0, KEYID0, origin="https://evil.example")))

    def test_tampered_body(self):
        msg = self.assertRefused(self.verify(sign(self.k0, KEYID0), body=b'{"a":2}'))
        self.assertEqual(msg, sr._MSG_DIGEST)

    def test_digest_rewritten_to_match_tampered_body(self):
        headers = sign(self.k0, KEYID0)
        d = base64.b64encode(hashlib.sha256(b'{"a":2}').digest()).decode()
        headers["Content-Digest"] = f"sha-256=:{d}:"
        self.assertRefused(self.verify(headers, body=b'{"a":2}'))

    def test_body_without_digest_coverage(self):
        headers = sign(self.k0, KEYID0, components=["@method", "@target-uri", "content-type"])
        self.assertRefused(self.verify(headers))

    def test_body_without_content_type_coverage(self):
        headers = sign(self.k0, KEYID0, components=["@method", "@target-uri", "content-digest"])
        self.assertRefused(self.verify(headers))

    def test_only_other_digest_algorithm(self):
        headers = sign(self.k0, KEYID0)
        headers["Content-Digest"] = "sha-512=:AAAA:"
        self.assertRefused(self.verify(headers))

    def test_missing_derived_components(self):
        for comps in (["@target-uri", "content-digest", "content-type"],
                      ["@method", "content-digest", "content-type"]):
            self.assertRefused(self.verify(sign(self.k0, KEYID0, components=comps)))

    def test_unknown_derived_component(self):
        comps = ["@method", "@target-uri", "@authority", "content-digest", "content-type"]
        headers = sign(self.k0, KEYID0, components=comps[:2] + comps[3:])
        headers["Signature-Input"] = headers["Signature-Input"].replace(
            '"@target-uri"', '"@target-uri" "@authority"')
        self.assertRefused(self.verify(headers))

    def test_duplicate_component(self):
        comps = ["@method", "@target-uri", "@method", "content-digest", "content-type"]
        self.assertRefused(self.verify(sign(self.k0, KEYID0, components=comps)))

    def test_covered_header_missing(self):
        headers = sign(self.k0, KEYID0, extra={"X-Target-Id": "42"},
                       components=["@method", "@target-uri", "content-digest",
                                   "content-type", "x-target-id"])
        del headers["X-Target-Id"]
        self.assertRefused(self.verify(headers))

    def test_each_required_param_missing(self):
        now = int(time.time())
        parts = {"created": f"created={now}", "expires": f"expires={now + 60}",
                 "nonce": f'nonce="{_nonce()}"', "keyid": f'keyid="{KEYID0}"',
                 "alg": 'alg="ed25519"', "tag": 'tag="clist-v1"'}
        for missing in parts:
            params = "".join(";" + v for k, v in parts.items() if k != missing)
            self.assertRefused(self.verify(sign(self.k0, KEYID0, params=params)), msg=missing)

    def test_duplicate_param(self):
        now = int(time.time())
        params = (f';created={now};expires={now + 60};nonce="{_nonce()}";keyid="{KEYID0}"'
                  f';alg="ed25519";tag="clist-v1";tag="clist-v1"')
        self.assertRefused(self.verify(sign(self.k0, KEYID0, params=params)))

    def test_wrong_tag_or_alg(self):
        now = int(time.time())
        for alg, tag in (("ed25519", "clist-v2"), ("rsa-pss-sha512", "clist-v1")):
            params = (f';created={now};expires={now + 60};nonce="{_nonce()}"'
                      f';keyid="{KEYID0}";alg="{alg}";tag="{tag}"')
            self.assertRefused(self.verify(sign(self.k0, KEYID0, params=params)))

    def test_params_as_tokens_not_strings(self):
        now = int(time.time())
        params = (f';created={now};expires={now + 60};nonce="{_nonce()}"'
                  f';keyid="{KEYID0}";alg=ed25519;tag="clist-v1"')
        self.assertRefused(self.verify(sign(self.k0, KEYID0, params=params)))

    def test_bad_nonce(self):
        for nonce in ("short", "A" * 23, "A" * 21 + "+"):
            self.assertRefused(self.verify(sign(self.k0, KEYID0, nonce=nonce)), msg=nonce)

    def test_window_over_60s(self):
        self.assertRefused(self.verify(sign(self.k0, KEYID0, window=61)))

    def test_expires_before_created(self):
        self.assertRefused(self.verify(sign(self.k0, KEYID0, window=-1)))

    def test_created_in_future(self):
        self.assertRefused(self.verify(sign(self.k0, KEYID0, now=int(time.time()) + 61)))

    def test_expired(self):
        msg = self.assertRefused(self.verify(sign(self.k0, KEYID0, now=int(time.time()) - 200)))
        self.assertEqual(msg, sr._MSG_EXPIRED)

    def test_two_clist_signatures(self):
        headers = sign(self.k0, KEYID0)
        headers["Signature-Input"] += ", " + headers["Signature-Input"]
        self.assertRefused(self.verify(headers))

    def test_malformed_headers(self):
        for field, value in (("Signature-Input", "clist=(\"@method\""),
                             ("Signature", "clist=:not base64:"),
                             ("Signature", 'clist="string"')):
            headers = sign(self.k0, KEYID0)
            headers[field] = value
            self.assertRefused(self.verify(headers), msg=value)

    def test_replay(self):
        headers = sign(self.k0, KEYID0)
        self.assertIsNone(self.verify(headers)[1])
        self.assertEqual(self.assertRefused(self.verify(headers)), sr._MSG_REPLAY)

    def test_nonce_store_down_fails_closed(self):
        class Down:
            def record(self, *a):
                raise OSError("disk gone")
        self.assertRefused(self.verify(sign(self.k0, KEYID0), nonce_store=Down()), 503)

    def test_invalid_signature_not_recorded(self):
        headers = sign(self.k1, KEYID0, nonce="A" * 22)
        self.assertRefused(self.verify(headers))
        self.assertIsNone(self.verify(sign(self.k0, KEYID0, nonce="A" * 22))[1])

    def test_key_users_off(self):
        self.assertRefused(self.verify(sign(self.k0, KEYID0), key_users=False), 403)

    def test_did_key_fragment_mismatch(self):
        other = DID0 + "#key-1"
        self.assertRefused(self.verify(sign(self.k0, other)))

    def test_other_did_methods(self):
        for keyid in ("did:example:123#k", "did:jwk:abc#0", "https://example.org#k",
                      DID0, DID0 + "#a#b"):
            self.assertRefused(self.verify(sign(self.k0, keyid)), msg=keyid)
        self.assertEqual(self.fake.requested, [])

    def test_misconfigured_service(self):
        for origin in ("https://survey.example.org/", "http://survey.example.org",
                       "http://10.0.0.1:80"):
            with self.assertRaises(ValueError):
                sr.verify_signed_request("GET", origin, "/", {}, b"",
                                         nonce_store=self.store, trust="open")

    def test_absolute_form_target(self):
        self.assertRefused(self.verify(sign(self.k0, KEYID0),
                                       target="https://survey.example.org/api/items?x=1"))


class DidWeb(Base):
    def setUp(self):
        super().setUp()
        self.mk0 = DID0[len("did:key:"):]

    def test_linked_key(self):
        self.fake.docs[WEB_URL] = web_doc(self.mk0)
        identity, err = self.verify(sign(self.k0, WEB_KEYID))
        self.assertIsNone(err)
        self.assertEqual(identity.qualified_id, WEB_DID)
        self.assertEqual(identity.iss, ISS)
        self.assertEqual(identity.username, "alice")
        self.assertFalse(identity.key_user)

    def test_key_users_off_does_not_affect_did_web(self):
        self.fake.docs[WEB_URL] = web_doc(self.mk0)
        self.assertIsNone(self.verify(sign(self.k0, WEB_KEYID), key_users=False)[1])

    def test_embedded_authentication_method(self):
        doc = web_doc(self.mk0)
        doc["authentication"] = [doc.pop("verificationMethod")[0]]
        self.fake.docs[WEB_URL] = doc
        self.assertIsNone(self.verify(sign(self.k0, WEB_KEYID))[1])

    def test_document_cached(self):
        self.fake.docs[WEB_URL] = web_doc(self.mk0)
        self.verify(sign(self.k0, WEB_KEYID))
        self.verify(sign(self.k0, WEB_KEYID))
        self.assertEqual(self.fake.requested, [WEB_URL])

    def test_untrusted_host_refused_without_fetch(self):
        self.fake.docs[WEB_URL] = web_doc(self.mk0)
        msg = self.assertRefused(self.verify(sign(self.k0, WEB_KEYID), issuers=()))
        self.assertEqual(msg, sr._MSG_ISSUER)
        self.assertEqual(self.fake.requested, [])

    def test_open_trust(self):
        self.fake.docs[WEB_URL] = web_doc(self.mk0)
        self.assertIsNone(self.verify(sign(self.k0, WEB_KEYID), trust="open", issuers=())[1])

    def test_unreachable(self):
        msg = self.assertRefused(self.verify(sign(self.k0, WEB_KEYID)))
        self.assertEqual(msg, sr._MSG_RESOLVE)

    def test_wrong_key_in_document(self):
        self.fake.docs[WEB_URL] = web_doc(sr.ed25519_to_multikey(_pub_bytes(self.k1)))
        self.assertRefused(self.verify(sign(self.k0, WEB_KEYID)))

    def test_document_rules(self):
        cases = {
            "id mismatch": web_doc(self.mk0, id="did:web:kvstore.example.org:users:bob"),
            "not under authentication": web_doc(self.mk0, authentication=[]),
            "only assertionMethod": web_doc(self.mk0, authentication=[],
                                            assertionMethod=[WEB_KEYID]),
            "relative reference": web_doc(self.mk0, authentication=["#key-1"]),
            "controller": web_doc(self.mk0, method={"controller": "did:web:evil.example"}),
            "type": web_doc(self.mk0, method={"type": "Ed25519VerificationKey2020"}),
            "revoked": web_doc(self.mk0, method={"revoked": "2026-01-01T00:00:00Z"}),
            "deactivated": web_doc(self.mk0, deactivated=True),
            "not ed25519": web_doc("z" + sr._b58encode(b"\x80\x24" + b"\x02" * 33)),
            "no methods": web_doc(self.mk0, verificationMethod=[]),
        }
        for name, doc in cases.items():
            sr.clear_cache()
            self.fake.docs[WEB_URL] = doc
            self.assertRefused(self.verify(sign(self.k0, WEB_KEYID)), msg=name)

    def test_method_defined_twice(self):
        doc = web_doc(self.mk0)
        doc["verificationMethod"].append(dict(doc["verificationMethod"][0]))
        self.fake.docs[WEB_URL] = doc
        self.assertRefused(self.verify(sign(self.k0, WEB_KEYID)))


class SqliteStore(unittest.TestCase):
    def test_record_and_replay_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "n.db")
            a, b = sr.SqliteNonceStore(path), sr.SqliteNonceStore(path)
            keep = time.time() + 120
            self.assertTrue(a.record(KEYID0, "n1", keep))
            self.assertFalse(b.record(KEYID0, "n1", keep))
            self.assertTrue(b.record(KEYID0, "n2", keep))
            self.assertTrue(b.record("other", "n1", keep))

    def test_concurrent_only_one_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = sr.SqliteNonceStore(os.path.join(tmp, "n.db"))
            results = []
            threads = [threading.Thread(
                target=lambda: results.append(store.record(KEYID0, "same", time.time() + 60)))
                for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(results.count(True), 1)

    def test_expired_pairs_pruned(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = sr.SqliteNonceStore(os.path.join(tmp, "n.db"))
            store.record(KEYID0, "old", time.time() - 1)
            store._last_prune = 0.0
            store.record(KEYID0, "new", time.time() + 60)
            with store._connect() as db:
                rows = db.execute("SELECT nonce FROM signature_nonces").fetchall()
            self.assertEqual(rows, [("new",)])


class RequestTarget(unittest.TestCase):
    def test_raw_uri_preferred(self):
        self.assertEqual(sr.request_target({"RAW_URI": "/a%2Fb?q=1", "PATH_INFO": "/a/b"}),
                         "/a%2Fb?q=1")

    def test_fallback(self):
        self.assertEqual(sr.request_target({"PATH_INFO": "/a b", "QUERY_STRING": ""}), "/a%20b")
        self.assertEqual(sr.request_target({"PATH_INFO": "/x", "QUERY_STRING": "q=1"}), "/x?q=1")


if __name__ == "__main__":
    unittest.main()
