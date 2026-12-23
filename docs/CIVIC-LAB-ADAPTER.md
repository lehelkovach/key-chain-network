# civic-lab/0.1 adapter

How KeyChain implements the [shared profile](INTEGRATION-PROFILE.md) and what
GovernChain and HumanKey must produce or accept. Module:
`keychain/civic_lab.py`; records: `keychain/jws.py`; use ledger:
`keychain/store.py` (`mandate_uses`, `civic_effects`); freshness:
`keychain/revocation.py`; persistent registry, lab status store and HTTP
status reader: `keychain/civic_adapters.py`; HTTP routes: `server.py`,
`keychain/service.py`. Tests: `tests/test_civic_lab.py`,
`tests/test_kc3_ledger.py`, `tests/test_civic_adapters.py`,
`tests/test_civic_http.py`. Shared vectors: `tests/vectors/civic_lab_v0_1.json`
(digests) and `tests/vectors/humankey_controller_receipt_example.json` (a
receipt signed by the TypeScript HumanKey package).

The verifier functions are pure and run in-process with injected
dependencies; that is still how GovernChain and HumanKey consume them. The
[HTTP surface](#http-surface) below runs the same functions behind KeyChain's
Flask routes, backed by SQLite, so the flow also works across a network.

## The flow and who runs what

```
HumanKey ──ControllerReceipt──▶ KeyChain ──Grant──▶ GovernChain ──Outcome──▶ caller
                                verify_controller    verify_grant
                                authorize            consume
agent ─────ReadMandate────────▶ GovernChain (authorize_read)
```

| Function | Owner | In | Out |
|---|---|---|---|
| `verify_controller(action, receipt, ctx)` | KeyChain | action, receipt JWS | `VerifiedController` \| `Denial` |
| `authorize(action, controller, standing, ctx)` | KeyChain | + Standing (or `ctx.policy`) | `IssuedGrant` (`.jws`, `.payload`) \| `Denial` |
| `verify_grant(action, grant, status, ctx)` | GovernChain | grant JWS, current `SubjectStatus` | `VerifiedIntent` \| `Denial`; writes nothing |
| `consume(action, grant, status, ctx)` | GovernChain | same | `Outcome` \| `Denial`; one effect per request, grant and slot |
| `authorize_read(actor, mandate, resource, ctx)` | GovernChain | `{"actorKind":"agent","agent":id}`, mandate JWS, resource id | `GrantedRead` \| `Denial` |

`ctx` is a `Context(clock, issuers, status, policy, audience, polities,
signer, ledger, grant_ttl_seconds=60, max_status_age_seconds=60)`. Nothing is
discovered at runtime: keys come from the `TrustedIssuerRegistry`, looked up by
`(issuer, typ, kid)`; a key trusted for receipts cannot sign grants. The
module ships in-memory implementations (`FixedClock`, `MemoryStatusReader`,
`MemoryPolicyReader`, `MemoryLedger`) for tests; `KeyChainStore` is the
production ledger.

## Action and digest

`parse_action` accepts exactly the profile's `ballot.cast` keys, or the
`explanation.read` shape (`profile, request, aud, polity, action, actorKind,
resource, issuedAt, expiresAt`: no subject, no choice, and it is never
reinterpreted as a write). Strings are non-empty printable ASCII, times are
integers, lifetime is 1–120 s, choices are `yes|no|abstain`.

`actionDigest = base64url_nopad(SHA-256(UTF-8("civic-lab/0.1/action\n" + JCS(action))))`
with JCS from `keychain.patronus.canonicalize`. The vectors file pins two
digests; the definition does not change without a new profile version.

## The JWS envelope

Every signed record is a compact JWS (`header.payload.signature`):

- Protected header, exactly three members: `{"alg":"EdDSA","kid":<kid>,"typ":<typ>}`.
  `kid` is the RFC 7638 thumbprint of the signer's OKP JWK
  (`keychain.keys.public_jwk(pk)["kid"]`, same as KeyChain roots). No `jku`,
  `jwk`, `x5u`: key URLs are never followed.
- Payload bytes **must be the RFC 8785 canonical form** of the claims. The
  verifier re-canonicalizes and rejects any other byte sequence (whitespace,
  key order, duplicate keys, floats). Producers in other languages: serialize
  with a JCS library, not `JSON.stringify`.
- `typ` values: `civic-lab/ControllerReceipt+jws`, `civic-lab/Grant+jws`,
  `civic-lab/ReadMandate+jws`; KeyChain's own
  `keychain/RevocationSnapshot+jws`. A record of one type never verifies as
  another.

Payload fields (all required, no extras; `profile` is `"civic-lab/0.1"`):

| Record | Fields |
|---|---|
| ControllerReceipt (HumanKey → KeyChain) | `profile, issuer, receiptId, subject, polity, request, actionDigest, aud, verifiedAt, expiresAt, credentialEpoch, userVerified` |
| Grant (KeyChain → GovernChain) | `profile, issuer, grantId, receiptId, subject, actorKind, polity, request, actionDigest, aud, issuedAt, expiresAt, credentialEpoch, admissionEpoch` |
| ReadMandate (HumanKey → GovernChain) | `profile, issuer, mandateId, principal, agent, polity, aud, action="explanation.read", resources[], depth=0, issuedAt, expiresAt` |
| Standing (admission store, unsigned input) | `polity, subject, franchise, active, eligibilitySlot, admissionEpoch` |

`grantId` is a UUIDv4 and doubles as the grant's `jti`. A grant expires at
the earliest of the action expiry, the receipt expiry and `now + grant_ttl`.

## Denial codes

`Denial.reason_code` is public; `Denial.diagnostic` is for the operator log.

| Code | When |
|---|---|
| `INVALID_SCHEMA` | unknown field, profile or action; wrong record `typ`; unsigned, malformed or non-canonical JWS; unknown issuer key; bad signature |
| `BINDING_MISMATCH` | request, subject, franchise or actionDigest differ between action and record (e.g. choice changed after approval); consumed request replayed with other contents |
| `WRONG_SCOPE` | aud or polity differ from the verifier's configuration or between action and record; resource not in the mandate |
| `EXPIRED` | `now >= expiresAt` of action, receipt, grant or mandate; receipt verified outside the action window; record outlives its parent |
| `REVOKED` | subject recovered (credentialEpoch stale) or suspended; standing inactive; admissionEpoch stale; issuer key retired; mandate revoked |
| `HUMAN_REQUIRED` | `actorKind=agent` on `ballot.cast`, grant or receipt; `userVerified=false` |
| `STATUS_UNKNOWN` | status store unavailable, subject unknown, or status evidence older than `max_status_age_seconds` |
| `ALREADY_CAST` | grant already spent; a second request for the same `(polity, motion, eligibilitySlot)` |

Writes never happen on a denial. An identical replay of an accepted request
returns the original `Outcome` (`request, effectId, actionDigest, acceptedAt,
reasonCode="ACCEPTED"`).

## Freshness

`SubjectStatus.as_of` and `MandateStatus.as_of` say when the status store
last attested the state; the verifier treats anything older than 60 s as
`STATUS_UNKNOWN`. For KeyChain's own revocations, `GET /revocations/snapshot`
(operator token) returns a `keychain/RevocationSnapshot+jws` signed by the
default trust root; `keychain.revocation.verify_snapshot(jws, resolve_jwk, now,
max_age_seconds=60)` checks it against the public JWKS and applies the same
bound. The endpoint stays behind the operator token because the snapshot
names every revoked agent; a deployment may proxy it, since the signature and
`issuedAt` keep a proxy from altering or ageing it.

## HTTP surface

All routes are JSON in, JSON out. Every route except the issuer document
needs the operator bearer token (`Authorization: Bearer $KEYCHAIN_API_TOKEN`).

| Method | Path | Body | Success | Who calls it |
|---|---|---|---|---|
| `POST` | `/civic/authorize` | `{action, controllerReceipt, standing}` | `200 {grant, grantId, expiresAt, actionDigest, receiptId}` | GovernChain, with HumanKey's receipt and its own admission record |
| `POST` | `/civic/consume` | `{action, grant, outcome?}` | `200` Outcome (`request, effectId, actionDigest, acceptedAt, reasonCode:"ACCEPTED"`) | GovernChain in the lab, where KeyChain hosts the effect ledger |
| `POST` | `/civic/authorize-read` | `{actor:{actorKind:"agent",agent}, mandate, resource}` | `200 {granted:true, agent, principal, polity, resource, mandateId, expiresAt}` | GovernChain for `explanation.read` |
| `GET` | `/.well-known/civic-lab/issuer.json` | | `200 {issuer, typ:"civic-lab/Grant+jws", kid, publicKeyJwk}` | GovernChain, once, to pin the grant key. **Unauthenticated** |
| `GET` / `POST` | `/civic/issuers` | descriptor `{issuer, typ, kid, publicKeyJwk:{kty,crv,x}}` | `201` new, `200` already trusted, `409 ISSUER_RETIRED` | operator |
| `DELETE` | `/civic/issuers/<kid>` | | `200 {kid, retired:[rows]}`; `404` unknown | operator: retire a HumanKey key |
| `PUT` / `GET` | `/civic/status/<polity>/<subject>` | `{credentialEpoch, admissionEpoch, eligibilitySlot, revoked?, suspended?, asOf?}` | `200` the stored record | operator, lab only |
| `PUT` | `/civic/mandates/<mandateId>/status` | `{revoked?, asOf?}` | `200 {mandateId, revoked, asOf}` | operator, lab only |

A denial is `{reasonCode, diagnostic, code:"civic_denied", error}` with one
of the eight codes above. Status: `INVALID_SCHEMA` 400, `STATUS_UNKNOWN` 503
(no evidence; retry later, never fall back), `ALREADY_CAST` 409, every other
code 403. The `diagnostic` is returned because every caller of these routes
currently holds the operator token; it must be dropped from the response for
non-operators once per-caller authorization exists (see below).

### Walkthrough with curl

Start a lab instance pinned to the vectors' clock (the override is refused
without `KEYCHAIN_LAB_CLOCK=1`, and logged at every start with it):

```bash
KEYCHAIN_API_TOKEN=devtoken KEYCHAIN_AUTO_BOOTSTRAP_ROOT=1 KEYCHAIN_DB_PATH=/tmp/lab.db \
KEYCHAIN_LAB_CLOCK=1 KEYCHAIN_CIVIC_CLOCK_OVERRIDE=1800000060 \
KEYCHAIN_CIVIC_AUDIENCE=governchain-lab KEYCHAIN_CIVIC_POLITIES=coop-a \
KEYCHAIN_CIVIC_ISSUER=keychain-lab python server.py
```

```bash
H=(-H 'Content-Type: application/json' -H "Authorization: Bearer devtoken")
V=tests/vectors/humankey_controller_receipt_example.json

# 1. GovernChain pins KeyChain's grant key. No token needed.
curl -s http://127.0.0.1:8102/.well-known/civic-lab/issuer.json
# {"issuer":"keychain-lab","kid":"...","publicKeyJwk":{"crv":"Ed25519","kty":"OKP","x":"..."},"typ":"civic-lab/Grant+jws"}

# 2. The operator trusts HumanKey's receipt key (or lists it in KEYCHAIN_CIVIC_ISSUERS).
curl -s "${H[@]}" -d "$(jq -c .issuerDescriptor $V)" http://127.0.0.1:8102/civic/issuers

# 3. The operator asserts the member's status for the lab (asOf defaults to the lab clock).
curl -s "${H[@]}" -X PUT -d '{"credentialEpoch":1,"admissionEpoch":1,"eligibilitySlot":"slot-b"}' \
  http://127.0.0.1:8102/civic/status/coop-a/member-b

# 4. GovernChain exchanges the receipt plus the member's standing for a grant.
curl -s "${H[@]}" -d "$(jq -c '{action, controllerReceipt: .jws,
  standing: {polity: .action.polity, subject: .action.subject, franchise: .action.franchise,
             active: true, eligibilitySlot: "slot-b", admissionEpoch: 1}}' $V)" \
  http://127.0.0.1:8102/civic/authorize
# {"grant":"eyJ...","grantId":"<uuid>","expiresAt":1800000120,"actionDigest":"REj0n-...","receiptId":"rcpt-example-001"}

# 5. Consume once; the same call again returns the same effectId.
curl -s "${H[@]}" -d "{\"action\": $(jq -c .action $V), \"grant\": \"$GRANT\"}" \
  http://127.0.0.1:8102/civic/consume
# {"acceptedAt":1800000060,"actionDigest":"REj0n-...","effectId":"<uuid>","reasonCode":"ACCEPTED","request":"req-007"}

# 6. A replay that claims a different outcome is a conflict.
curl -s "${H[@]}" -d "{\"action\": ..., \"grant\": \"$GRANT\", \"outcome\": {...,\"effectId\":\"other\"}}" \
  http://127.0.0.1:8102/civic/consume
# 409 {"reasonCode":"ALREADY_CAST", ...}

# 7. Retire the HumanKey key; the next receipt from it is REVOKED (403).
curl -s "${H[@]}" -X DELETE http://127.0.0.1:8102/civic/issuers/$(jq -r .kid $V)
```

`scripts/civic_lab_smoke.sh` runs exactly this sequence (42 checks) against a
running instance: `KEYCHAIN_URL=http://127.0.0.1:8102 KEYCHAIN_API_TOKEN=devtoken
bash scripts/civic_lab_smoke.sh`.

### Consume semantics

`consume` is the one write. The request, the grant id and
`(polity, motion, eligibilitySlot)` are reserved in the same SQLite
transaction as the effect (`KeyChainStore.commit_effect`). An identical replay
returns the recorded Outcome. The optional `outcome` member is the Outcome the
caller believes was recorded: when it matches, the reply is the same `200`;
when it differs, `409 ALREADY_CAST`; when no effect exists for the request,
`400 INVALID_SCHEMA`. A second grant for an already consumed request is
`BINDING_MISMATCH` (403), a new request from the same slot is `ALREADY_CAST`
(409), and a status outage at consumption is `STATUS_UNKNOWN` (503) with the
grant's single use still unspent. Nothing is written on any denial.

### Configuration

| Variable | Meaning |
|---|---|
| `KEYCHAIN_CIVIC_AUDIENCE` | The `aud` this instance accepts. Unset: the `/civic` routes answer `500 misconfigured`; the issuer document still works |
| `KEYCHAIN_CIVIC_POLITIES` | Comma-separated polities served; empty means any |
| `KEYCHAIN_CIVIC_ISSUER` | The `issuer` in grants and the issuer document (default `keychain`). Grants are signed by the default trust root's key, so the document's `kid` is also in `/.well-known/keychain/jwks.json` |
| `KEYCHAIN_CIVIC_ISSUERS` | JSON file of HumanKey issuer descriptors (a list, or `{"issuers":[...]}`), trusted at startup. A malformed descriptor or a wrong `kid` refuses to start; a key retired through the API is skipped with a warning and stays retired |
| `KEYCHAIN_HUMANKEY_STATUS_URL` | Read status from a HumanKey service instead of the lab tables (below). With it set, the `PUT /civic/status` and `PUT /civic/mandates` routes answer `409 STATUS_SOURCE_REMOTE` |
| `KEYCHAIN_CIVIC_GRANT_TTL_SECONDS`, `KEYCHAIN_CIVIC_MAX_STATUS_AGE_SECONDS` | `grant_ttl_seconds` and `max_status_age_seconds` of the `Context` (both default 60) |
| `KEYCHAIN_LAB_CLOCK`, `KEYCHAIN_CIVIC_CLOCK_OVERRIDE` | Pin the clock the civic routes read, for the vectors. Honoured only together; the override alone is a startup error. Nothing else (tokens, certificates, snapshots) reads the pinned clock |

`/metrics` reports all of these (`civic_audience`, `civic_polities`,
`civic_issuer`, `civic_status_source`, `lab_clock`, `civic_clock_override`).

### Status and standing: where the truth lives

KeyChain is the source of truth for neither. **Standing** (membership in the
frozen franchise) belongs to GovernChain's admission store and is supplied by
the caller in the `/civic/authorize` body; it is checked exactly as the
offline `authorize` checks it (polity, subject and franchise must match the
action, `active` must be true, `admissionEpoch` must be current). **Subject
and mandate status** (credential epoch, admission epoch, eligibility slot,
revocation, suspension) belong to HumanKey and the admission adapter. The
service reads them through one interface with two implementations:

- `StoreStatusReader` (default): the `civic_subject_status` and
  `civic_mandate_status` tables, written by the operator routes. This is the
  lab configuration; `asOf` is recorded so the 60 s freshness bound applies
  to operator assertions too.
- `HttpStatusReader` (`KEYCHAIN_HUMANKEY_STATUS_URL`): on each check,
  `GET {url}/subjects/{polity}/{subject}` and `GET {url}/mandates/{mandateId}`
  with `Accept: application/json`, path segments percent-encoded, 3 s
  timeout. Expected `200` bodies, all members required and no others:

  ```json
  {"polity":"coop-a","subject":"member-b","credentialEpoch":1,"admissionEpoch":1,
   "eligibilitySlot":"slot-b","revoked":false,"suspended":false,"asOf":1800000060}
  {"mandateId":"mandate-1","revoked":false,"asOf":1800000060}
  ```

  `404` means unknown. Any other status, a transport error, a timeout or a
  body that is not exactly this shape reads as unknown, and the verifier
  denies with `STATUS_UNKNOWN` and writes nothing. A remote read is not
  atomic with the local commit; the profile accepts that for the lab only,
  which is why the store reader is the default.

### Why these routes sit behind the operator token

The callers are GovernChain and the lab operator, and KeyChain has one
credential today: the shared operator bearer token (review finding F5, second
half). Putting `/civic/authorize` and `/civic/consume` behind it means an
unauthenticated party cannot mint grants, spend them, or learn a prior
outcome (the profile forbids returning one to an unauthenticated caller). It
also means GovernChain holds a token that can mint agents; that is the open
item. Per-caller authorization, a GovernChain credential that may only call
the three civic routes and an operator credential for the registry and
status routes, is not built. Until it is, the `diagnostic` member is returned
to callers because they are, by construction, operators. The issuer document
is public because it holds only a public key and is what lets GovernChain
verify grants offline without talking to KeyChain again.

## Vendoring the verifier

```bash
pip install "keychain-network @ git+https://github.com/lehelkovach/key-chain-network"
python -c "from keychain.verify import verify_grant, load_issuer_descriptor"
```

`cryptography` is the only dependency; Flask and SQLite are never imported.
`tests/test_package_isolation.py::TestVerifyPackage` proves it by verifying a
grant and a revocation snapshot from a vendored copy with `flask`, `werkzeug`,
`sqlite3` and `gunicorn` blocked. GovernChain's side, in full:

```python
from keychain import verify

registry = verify.TrustedIssuerRegistry()
registry.add_descriptor(verify.load_issuer_descriptor(issuer_json))   # from /.well-known/civic-lab/issuer.json
ctx = verify.Context(clock=verify.SystemClock(), issuers=registry, status=None,
                     audience="governchain-lab", polities=["coop-a"])
status = verify.SubjectStatus(credential_epoch, admission_epoch, slot, as_of)  # from the status store
intent = verify.verify_grant(action, grant_jws, status, ctx)
if isinstance(intent, verify.Denial):
    ...  # intent.reason_code
```

## Consuming this from the other repositories

- **HumanKey** signs ControllerReceipts (and ReadMandates) with the envelope
  above and publishes its public JWK out of band; KeyChain's operator adds it
  to the registry for `civic-lab/ControllerReceipt+jws`. `userVerified` must be
  `true`, `verifiedAt` inside the action window, `expiresAt` no later than the
  action's.
- **GovernChain** pins KeyChain's grant key for `civic-lab/Grant+jws`, runs
  `verify_grant`/`consume` with its one transactional status store, and keeps
  the request, grant and slot uniqueness in the same transaction as the effect
  (`KeyChainStore.commit_effect` is the reference). It must deny on
  `STATUS_UNKNOWN` rather than fall back to the last known state.
- Both consume `tests/vectors/civic_lab_v0_1.json` unchanged.
