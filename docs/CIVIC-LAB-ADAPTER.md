# civic-lab/0.1 adapter

How KeyChain implements the [shared profile](INTEGRATION-PROFILE.md) and what
GovernChain and HumanKey must produce or accept. Module:
`keychain/civic_lab.py`; records: `keychain/jws.py`; use ledger:
`keychain/store.py` (`mandate_uses`, `civic_effects`); freshness:
`keychain/revocation.py`. Tests: `tests/test_civic_lab.py`,
`tests/test_kc3_ledger.py`. Shared digest vectors:
`tests/vectors/civic_lab_v0_1.json`.

This is the offline fixture. No HTTP route exposes it yet; the three parties
run the functions below in-process with injected dependencies.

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
