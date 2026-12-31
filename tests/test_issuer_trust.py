# Tests for the trusted-issuer set built from a home issuer's host
# agreements (draft host-agreements.md section 5.3.4). No network: the
# fetcher and clock are fakes, and refreshes run inline.
#
# Run (mount somewhere other than /lib, which would hide the image's own
# system libraries):
#   docker run --rm -v /srv/shared/clist-kvstore-auth:/authlib:ro -w /authlib \
#     -e PYTHONDONTWRITEBYTECODE=1 pastebin-pastebin python -m unittest discover -s tests

import unittest
from unittest import mock

from clist_kvstore_auth import issuer_trust
from clist_kvstore_auth.issuer_trust import (
    HOST_AGREEMENTS_SPEC, IssuerTrust, parse_accepts,
)
from clist_kvstore_auth.safe_fetch import FetchError

HOME = "https://kvstore.example.org"
B = "https://kvstore.b.example"
C = "https://kvstore.c.example"
D = "https://kvstore.d.example"
DOC_URL = HOME + "/.well-known/clist-service.json"


def document(accepts, **entry):
    return {"url": DOC_URL,
            "specs": {HOST_AGREEMENTS_SPEC: [dict(version="1.0", accepts=accepts, **entry)]}}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Home:
    """Stands in for safe_fetch.fetch_json: serves one document (or raises),
    and records every URL requested."""

    def __init__(self, doc):
        self.doc = doc
        self.requested = []

    def __call__(self, url):
        self.requested.append(url)
        if isinstance(self.doc, Exception):
            raise self.doc
        return self.doc


def trust(home_fetch, clock, additions=(), exclusions=(), **kwargs):
    return IssuerTrust(HOME, additions, exclusions, fetch=home_fetch, clock=clock,
                       background=False, **kwargs)


class ParseAccepts(unittest.TestCase):
    def test_reads_version_1_entry(self):
        self.assertEqual(parse_accepts(document([B, C]), HOME), (B, C))

    def test_missing_entry_means_no_agreements(self):
        self.assertEqual(parse_accepts({"url": DOC_URL, "specs": {}}, HOME), ())
        self.assertEqual(parse_accepts({"url": DOC_URL}, HOME), ())

    def test_other_version_only_means_no_agreements(self):
        doc = {"url": DOC_URL, "specs": {HOST_AGREEMENTS_SPEC: [{"version": "2.0", "accepts": [B]}]}}
        self.assertEqual(parse_accepts(doc, HOME), ())

    def test_drops_invalid_duplicate_and_home_entries(self):
        accepts = [B, B, "http://kvstore.c.example", C + "/", "https://KVSTORE.D.example",
                   HOME, 42, None, D]
        self.assertEqual(parse_accepts(document(accepts), HOME), (B, D))

    def test_cap(self):
        many = [f"https://k{i}.example" for i in range(5)]
        with self.assertLogs(issuer_trust.log, "WARNING"):
            self.assertEqual(parse_accepts(document(many), HOME, limit=3), tuple(many[:3]))

    def test_malformed_documents_raise(self):
        for doc in ([], {"url": DOC_URL, "specs": []},
                    {"url": DOC_URL, "specs": {HOST_AGREEMENTS_SPEC: {}}},
                    document("https://kvstore.b.example"),
                    dict(document([B]), url="https://elsewhere.example/.well-known/clist-service.json")):
            with self.subTest(doc=doc), self.assertRaises(FetchError):
                parse_accepts(doc, HOME)


class Trust(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()

    def test_home_accepts_and_additions(self):
        home = Home(document([B]))
        t = trust(home, self.clock, additions=(C,))
        self.assertEqual(t.issuers(), (HOME, B, C))
        self.assertEqual(home.requested, [DOC_URL])

    def test_exclusions_beat_accepts_and_additions_but_not_home(self):
        t = trust(Home(document([B, C])), self.clock, additions=(D,),
                  exclusions=(B, D, HOME))
        self.assertEqual(t.issuers(), (HOME, C))

    def test_reads_at_most_every_ten_minutes(self):
        home = Home(document([B]))
        t = trust(home, self.clock)
        t.issuers()
        self.clock.now += 599
        t.issuers()
        self.assertEqual(len(home.requested), 1)
        home.doc = document([C])
        self.clock.now += 1
        self.assertEqual(t.issuers(), (HOME, C))
        self.assertEqual(len(home.requested), 2)

    def test_removed_host_drops_out_on_refresh(self):
        home = Home(document([B]))
        t = trust(home, self.clock)
        self.assertEqual(t.issuers(), (HOME, B))
        home.doc = document([])
        self.clock.now += 600
        self.assertEqual(t.issuers(), (HOME,))

    def test_failure_keeps_last_good_and_retries_after_a_minute(self):
        home = Home(document([B]))
        t = trust(home, self.clock)
        t.issuers()
        home.doc = FetchError("down")
        self.clock.now += 600
        with self.assertLogs(issuer_trust.log, "WARNING"):
            self.assertEqual(t.issuers(), (HOME, B))
        self.clock.now += 59
        t.issuers()
        self.assertEqual(len(home.requested), 2)
        self.clock.now += 1
        with self.assertLogs(issuer_trust.log, "WARNING"):
            t.issuers()
        self.assertEqual(len(home.requested), 3)

    def test_last_good_expires_after_24_hours(self):
        home = Home(document([B]))
        t = trust(home, self.clock, additions=(C,))
        t.issuers()
        home.doc = FetchError("down")
        self.clock.now += 86400
        with self.assertLogs(issuer_trust.log, "WARNING"):
            self.assertEqual(t.issuers(), (HOME, B, C))
        self.clock.now += 61
        with self.assertLogs(issuer_trust.log, "WARNING"):
            self.assertEqual(t.issuers(), (HOME, C))
        home.doc = document([B])
        self.clock.now += 60
        self.assertEqual(t.issuers(), (HOME, B, C))

    def test_first_read_failing_trusts_home_and_additions(self):
        t = trust(Home(FetchError("down")), self.clock, additions=(C,))
        with self.assertLogs(issuer_trust.log, "WARNING"):
            self.assertEqual(t.issuers(), (HOME, C))

    def test_malformed_document_counts_as_failure(self):
        home = Home(document([B]))
        t = trust(home, self.clock)
        t.issuers()
        home.doc = {"url": DOC_URL, "specs": []}
        self.clock.now += 600
        with self.assertLogs(issuer_trust.log, "WARNING"):
            self.assertEqual(t.issuers(), (HOME, B))

    def test_home_must_be_canonical(self):
        for home in ("http://kvstore.example.org", HOME + "/", "", None):
            with self.subTest(home=home), self.assertRaises(ValueError):
                IssuerTrust(home)

    def test_background_refresh_does_not_block(self):
        home = Home(document([B]))
        t = IssuerTrust(HOME, fetch=home, clock=self.clock)
        self.assertEqual(t.issuers(), (HOME, B))        # first read inline
        home.doc = document([C])
        self.clock.now += 600
        started = []
        with mock.patch.object(issuer_trust.threading, "Thread") as thread:
            thread.return_value.start.side_effect = lambda: started.append(1)
            self.assertEqual(t.issuers(), (HOME, B))    # current list, read queued
            self.assertEqual(t.issuers(), (HOME, B))    # no second read claimed
        self.assertEqual(started, [1])
        t._read()                                       # the queued read runs
        self.assertEqual(t.issuers(), (HOME, C))


class FromEnv(unittest.TestCase):
    def test_reads_the_three_variables(self):
        env = {"KVSTORE_URL": HOME,
               "ALLOWED_KVSTORE_URLS": f"{HOME}, {B},not-a-url,{C}/",
               "EXCLUDED_KVSTORE_URLS": f"{D}"}
        with mock.patch.dict("os.environ", env, clear=True), \
                self.assertLogs(issuer_trust.log, "WARNING"):
            t = IssuerTrust.from_env(fetch=Home(document([D])), clock=Clock(),
                                     background=False)
        self.assertEqual(t.additions, (B,))
        self.assertEqual(t.issuers(), (HOME, B))

    def test_missing_home_is_an_error(self):
        with mock.patch.dict("os.environ", {}, clear=True), self.assertRaises(ValueError):
            IssuerTrust.from_env()


if __name__ == "__main__":
    unittest.main()
