# clist-kvstore-auth

Local JWT/JWKS verification of kvstore login tokens ("Pattern B"), shared
across the `/srv/apps` backends. Replaces the round-trip callback
(`GET {KVSTORE_URL}/auth/verify`) with local signature verification against
the issuing kvstore's own `/.well-known/jwks.json` — the method kvstore's
`AUTH.md` already documents as correct, which no app currently implements.

## Design

Two independent pieces — keep them separate, don't conflate them:

1. **Signature verification is open — no allowlist.** A JWT's `iss` claim
   names the kvstore instance that signed it. We fetch *that* instance's
   JWKS and verify against it — any instance, no pre-registration. This is
   what makes "bring your own kvstore" (`AUTH.md` §7) actually true instead
   of aspirational. An allowlist here would silently turn open federation
   into a walled garden.
2. **A bare username is not a complete identity once any instance can mint
   one.** `alice@kvstore.mooc.ca` and `alice@someone-elses-kvstore.com` are
   different people. Every ownership/authorship check must use
   `qualified_id` (`did:web:<host-from-iss>:users:<username>`), never the
   bare `username`, which is display-only.

Opaque (non-JWT) tokens are a backward-compatible fallback for
pre-migration sessions: kvstore holds the hash and we can't verify it
locally, so we fall back to the callback and treat the result as issued by
the app's own `default_kvstore_url` — true by construction, since no other
instance could have minted that token.

`ADMIN_USERNAMES`-style checks are the one place an issuer allowlist
belongs: admin rights are an operator's own grant, scoped to issuer(s) the
operator trusts, not a general-federation feature. `is_admin()` reads that
allowlist from a standardized env var — `ALLOWED_KVSTORE_URLS`
(comma-separated), falling back to the app's own `KVSTORE_URL` if unset —
rather than open-verifying. This is the one env var name for "which
issuers are trusted" across every app; it's also the intended convention
for other global, cross-app config going forward, not just this one case.

## Modules / stack / used by

| Module                        | Stack            | Used by |
|--------------------------------|-------------------|---------|
| `clist_kvstore_auth.sync`      | Flask + requests  | pastebin, survey, localrss_reader, discussions, latex_compile, server_status |
| `clist_kvstore_auth.asyncio`   | FastAPI + httpx   | annotations, opml2json |
| `clist_kvstore_auth.service_token` | any sync app (stdlib + PyJWT) | pastebin (first) — see "Service tokens" below |
| `clist_kvstore_auth.issuer_trust` | any sync app (stdlib) | pastebin (first) — see "Trusted issuers from host agreements" below |
| `clist_kvstore_auth.signed_request` | any sync app (stdlib + cryptography) | kvstore (first, H7) — see "Signed requests" below |
| `clist_kvstore_auth.safe_fetch`, `.issuer_keys` | stdlib | internal: key fetching for `sync`, `service_token` and `signed_request` |
| `clist_kvstore_auth.identity`  | —                 | `Identity` / `qualified_id`, shared by all of the above |

(`collab` is Node/Hocuspocus — out of scope for this package; it gets a
hand-mirrored JS implementation of the same contract in its own `auth.js`,
per the migration plan.)

A module literally named `clist_kvstore_auth/asyncio.py` is safe: Python
3's default absolute-import resolves a bare `import asyncio` inside it to
the stdlib module, not to itself.

## Installing (pinned to a commit)

Same discipline as `clist-server-admin` — pin to a commit SHA via the
GitHub archive-tarball URL, not `git+https://` (tarball URLs are
content-addressed by commit; a branch ref can change under you). Add to
`requirements.txt` with the extra matching your variant:

```
# Flask apps:
clist-kvstore-auth[sync] @ https://github.com/Downes/clist-kvstore-auth/archive/<sha>.tar.gz

# FastAPI apps:
clist-kvstore-auth[asyncio] @ https://github.com/Downes/clist-kvstore-auth/archive/<sha>.tar.gz
```

`PyJWT[crypto]` is a direct dependency of the package itself (needed for
ES256 verification), so adopting apps don't need to add it separately.

## Contract (shared across variants)

```python
@dataclass(frozen=True)
class Identity:
    username: str      # bare `sub` claim — display only, never an ownership key
    iss: str            # issuer that actually signed/vouched for this token
    qualified_id: str   # "did:web:<host-from-iss>:users:<username>" — THE
                         # ownership/authorship key

verify_token(authorization, default_kvstore_url, timeout=5.0)
    -> (Identity, None) | (None, (body: dict, status: int))
    # asyncio variant: same signature, `await` it.

qualified_id(iss, username) -> str

owns(stored_value, identity, default_kvstore_url) -> bool
    # True for an exact qualified_id match, OR a legacy bare-username match
    # where the token's issuer is the app's own default kvstore (i.e. a
    # pre-migration row, implicitly scoped to the only instance that
    # existed when it was written). No data backfill needed — old rows
    # keep working as-is under this rule.

is_admin(identity) -> bool
    # identity.username in ADMIN_USERNAMES (env, comma-separated) AND
    # identity.iss in ALLOWED_KVSTORE_URLS (env, comma-separated; falls
    # back to KVSTORE_URL if unset).
```

See each module's header comment for the full adoption checklist (5 steps:
install, swap verify_token's body, switch ownership comparisons to
`owns()`, switch storage writes to `identity.qualified_id`, set
`ADMIN_USERNAMES`/`ALLOWED_KVSTORE_URLS` and call `is_admin()`).

## Standardized env var: `ALLOWED_KVSTORE_URLS`

`is_admin()` is self-contained, matching the sibling `clist-server-admin`
package's `is_admin(username)` convention (reads env, takes no
collections as arguments) — it reads `ADMIN_USERNAMES` and
`ALLOWED_KVSTORE_URLS` directly.

`ALLOWED_KVSTORE_URLS` (comma-separated kvstore URLs) is now the one
standardized env var name for "which issuers are trusted," used the same
way in every app, not picked per app. Apps that don't need multiple
trusted issuers can omit it entirely — `is_admin()` falls back to the
app's own `KVSTORE_URL` in that case, so single-instance ops need zero new
config.

Three apps (opml2json, survey, localrss_reader) already had
`ALLOWED_KVSTORE_URLS` for an unrelated purpose (opml2json's: an SSRF
guard gating which kvstore *any* caller's token could be verified against
at all). Under Pattern B that older, broader meaning narrows everywhere to
just "which issuer(s) to trust for admin rights" — verification itself is
now open to any issuer regardless of this var. Each app's CLAUDE.md should
call out that narrowing explicitly when Pattern B lands there.

This is also meant as the standing convention for future global,
cross-app config of this shape — not a one-off for this package.

## Service tokens (spec v1.0, added 2026-12-30)

Implements the CList service-authentication spec
(https://clist.mooc.ca/docs/service-authentication.md): a client trades
its kvstore login token at `POST {issuer}/auth/token` for a 600-second
ES256 `at+jwt` token whose `aud` names exactly one service.

```python
from clist_kvstore_auth.service_token import (
    is_service_token, verify_service_token, trusted_issuers, WWW_AUTHENTICATE)

verify_service_token(authorization, service_origin, *, trust, issuers=())
    -> (Identity, None) | (None, (body: dict, 401))
    # service_origin: this service's canonical https origin (the expected aud).
    # trust: "allowlist" (issuers must list iss; refused before any fetch)
    #        or "open". Services that store data SHOULD use "allowlist" (spec 5).
    # Raises ValueError if service_origin or trust is misconfigured.

is_service_token(authorization) -> bool    # unverified typ check, for dispatch only
trusted_issuers() -> tuple                 # ALLOWED_KVSTORE_URLS, else KVSTORE_URL;
                                           # non-canonical entries dropped
WWW_AUTHENTICATE                           # send on a service-token 401 (spec 11.1)
```

Keys come from `{iss}/.well-known/oauth-authorization-server` →
`jwks_uri` (same origin, metadata `issuer` must equal `iss`). Never put a
service token in a URL (spec 6.6).

**This narrows `ALLOWED_KVSTORE_URLS` again, for service tokens only:** for
a service using `trust="allowlist"`, it now also decides which issuers'
service tokens are accepted. Login (session) tokens are still verified
open to any issuer, as described above.

## Trusted issuers from host agreements (2026-12-31)

Draft addition to the spec (CList `docs/host-agreements.md` §5.3.4): a
service trusts its home issuer plus every issuer the home issuer accepts.

```python
from clist_kvstore_auth.issuer_trust import IssuerTrust

TRUST = IssuerTrust.from_env()       # once, at import
verify_service_token(auth, origin, trust="allowlist", issuers=TRUST.issuers())
# also use TRUST.issuers() for the discovery document's `issuers` and
# RFC 9728 `authorization_servers`, so what is advertised is what is accepted
```

trusted = `KVSTORE_URL` (home, never excludable) + the home's `accepts` +
`ALLOWED_KVSTORE_URLS` (local additions) − `EXCLUDED_KVSTORE_URLS`.

- The home's `/.well-known/clist-service.json` is read via `safe_fetch`
  at most every 10 minutes; later refreshes run in a background thread.
- A failed or malformed read retries after 60 s; the last good `accepts`
  is kept for 24 hours, then dropped until a read succeeds.
- No host-agreements entry (an older kvstore) means no agreements.
  Invalid `accepts` entries are dropped; at most 100 are used.
- Grants no admin rights: `is_admin()` is unchanged.

The per-process state assumes one worker process (or accepts that each
worker refreshes on its own schedule).

## Signed requests (spec section 7, added 2027-01-01)

RFC 9421 HTTP Message Signatures with label `clist`, made with an Ed25519
key named by a DID URL (`keyid`): a `did:key` (service key or shared
identity, decoded locally) or a key linked to a `did:web` identity (spec
7.5, document fetched via `safe_fetch` after issuer trust).

```python
from clist_kvstore_auth.signed_request import (
    is_signed_request, verify_signed_request, request_target,
    SqliteNonceStore, ACCEPT_SIGNATURE)

NONCES = SqliteNonceStore(os.path.join(DATA_DIR, "nonces.db"))

if is_signed_request(request.headers):
    identity, err = verify_signed_request(
        request.method, SERVICE_ORIGIN, request_target(request.environ),
        request.headers, request.get_data(), nonce_store=NONCES,
        trust="allowlist", issuers=TRUST.issuers(), key_users=True)
    # 401 -> send Accept-Signature: ACCEPT_SIGNATURE; 403 final; 503 retry later
```

- Returns `(SignedIdentity, None)` or `(None, ({"error": ...}, status))`.
  `SignedIdentity` starts with the same three fields as `Identity`
  (`username`, `iss`, `qualified_id`), so ownership code keyed on
  `qualified_id` works for both. `qualified_id` is the DID; `iss` is
  `None` for a `did:key`; `key_user` is True for a `did:key`.
- **Covered headers.** `identity.covered` lists what the signature
  covers. A route that decides anything from another header MUST refuse
  the request unless that header is in `covered` (spec 7.1).
- **Target URI** is `SERVICE_ORIGIN` + the raw request target. Pass
  `request_target(request.environ)` (gunicorn's `RAW_URI`); never
  `request.full_path`, which appends `?` even without a query. Proxies
  may change Host and scheme but not the path or query.
- **Replay store.** `SqliteNonceStore(path)`: one file shared by every
  worker that opens it; the primary key makes check-and-record atomic;
  expired pairs pruned once a minute. A store error refuses the request
  (503). `MemoryNonceStore` is for tests and single-process use only.
- `key_users=False` refuses `did:key` identities with 403.
- `resolve_key(keyid, trust=, issuers=, key_users=)` is exposed for
  WebSocket authentication (spec 11.2), which checks keys the same way.
- CORS is the app's or Caddy's job: allow request headers `Signature`,
  `Signature-Input`, `Content-Digest`; expose `WWW-Authenticate`,
  `Accept-Signature`, `Retry-After`; never `Allow-Credentials`. Never log
  the `Signature` header.

## Safe key fetching (2026-12-30)

`iss` comes from a token nobody has verified yet, so fetching its keys
must not let a stranger make the service call arbitrary addresses. All
key fetches (session JWKS too, not just service tokens) go through
`safe_fetch` (spec 8): https only; `iss` must be a canonical origin;
every resolved address must be public, and the connection goes to the
checked address; no redirects; 5 s timeout; 64 KiB cap; bounded cache
(64 issuers, 10 min) with failures cached for 60 s; an unknown `kid`
refetches at most once a minute.

Behaviour change for the session path: a login token whose `iss` isn't a
canonical public https origin (e.g. `http://kvstore:5000`) is now refused
instead of fetched.

## Tests

```bash
docker run --rm -v /srv/shared/clist-kvstore-auth:/pkg:ro -w /pkg \
  -e PYTHONDONTWRITEBYTECODE=1 pastebin-pastebin \
  python -m unittest discover -s tests
```
(Mount at `/pkg`, not `/lib` — `/lib` hides the image's system libraries.)
