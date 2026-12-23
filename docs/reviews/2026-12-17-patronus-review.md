# KeyChain review for Patronus (KC-1), 2026-12-17

Scope: branch `cursor/keychain-agent-id-minting-415b` at `6ed0e81`, read as the
starting point for rung KC-1 of the Patronus roadmap (`computenet-cloud`
`ROADMAP.md`, section "KeyChain"). Areas read: key generation, storage and
at-rest protection; signing and verification; delegation and attenuation;
revocation and replay; agent-id minting. File:line references are to that
commit.

Facts (what the code does, what was run, what was reproduced) are kept apart
from opinions (what Patronus should do about it), which are marked as such.

## 1. What it does (facts)

KeyChain is a Flask service and a Python library that mints agent identities
for IAC-Bus:

- **Identity**: an `agent_uuid` (UUIDv4, or UUIDv5 over `<root kid>|<handle>`
  in `derived` mode, `keychain/identity.py:253-267`) and an ACP v2 handle
  `agent:<brand>.<repo>.<ordinal>`.
- **Keys**: Ed25519 only; key ids are RFC 7638 JWK thumbprints
  (`keychain/keys.py:74-99`). Private keys the service keeps (roots, and agents
  minted with `custody=keychain`) are sealed with AES-256-GCM under an HKDF-SHA256
  key derived from `KEYCHAIN_MASTER_KEY`, with the key id as AAD
  (`keychain/keys.py:156-198`). Plaintext storage needs
  `KEYCHAIN_ALLOW_PLAINTEXT_KEYS` and shows on `/health` (`keychain/keys.py:201-249`).
  With `custody=agent` the private JWK is returned once and only the public half
  is stored (`keychain/service.py:734-744`); a caller can also bring its own
  public key.
- **Certificates**: JSON documents signed over canonical JSON of everything but
  `signature` (`keychain/certificates.py:47-56`), chained leaf to a self-signed
  root. `verify_chain` (`keychain/certificates.py:330-409`) checks version, type,
  expiry and not-before with 60 s skew, optional revocation, signatures, issuer
  key/cert ids, validity nesting, capability attenuation and ordinal parenting,
  and that the root's `subject.key_id` is in the trusted list. Chains are capped
  at 16.
- **Delegation**: capabilities are dotted paths with `x.*` subtrees and `*`
  (`keychain/capabilities.py`). `attenuate` refuses anything the issuer cannot
  cover; `is_attenuation` is re-checked on every link at verification time. With
  `issuer=auto` a parent in KeyChain custody signs its child; otherwise the root
  signs (`keychain/service.py:519-565`).
- **Tokens**: compact EdDSA JWS, either self-contained (agent-signed, chain in
  the `kcc` header) or authority-signed (root-signed, resolved through JWKS)
  (`keychain/tokens.py`). TTL default 1 h, service maximum 7 d
  (`keychain/config.py:16-17`), library maximum 30 d (`keychain/tokens.py:32`).
- **Revocation**: `revoke_agent` cascades to descendants, marks them revoked,
  drops any sealed private key and records cert and key ids
  (`keychain/service.py:892-937`). `verify_chain` accepts an `is_revoked`
  callable; the service builds one from the store. `GET /revocations` lists
  records.
- **Storage**: SQLite with one connection behind an `RLock`
  (`keychain/store.py:188-189`), UNIQUE on handle and key id; Postgres DDL is
  documented but not wired.

## 2. Test results (facts)

Command, run in this checkout on branch `patronus` (created from
`origin/cursor/keychain-agent-id-minting-415b` at `6ed0e81`), Python 3.13.18,
after `pip install -r requirements.txt -r requirements-dev.txt`:

```
python -m pytest -q
502 passed in 2.62s
```

After adding `tests/test_review_findings.py` (this change), the same command
gives `502 passed, 4 xfailed`. The four `xfail(strict=True)` tests reproduce
findings F1 and F2 below; they start failing the suite as soon as either is
fixed, which forces the marker to be removed with the fix.

**Update, same day:** F1 and F2 are fixed in `028af51`. The four reproductions
are now plain tests, with ten more, and the same command gives `624 passed`
(the count includes KC-2's tests from `c31ec9d`).

Not run: `scripts/keychain_smoke.sh` against a live server, the CI matrix
(Python 3.10 and 3.12), Postgres.

## 3. Findings, ranked (facts, each reproduced or read)

| # | Severity | Where | Finding |
|---|---|---|---|
| F1 | Critical, **fixed in `028af51`** | `keychain/certificates.py:396-399`, `:183-189`, `:244` | **Trust is anchored on a declared field, not on a key.** The root's trust check compares `subject.key_id` (a string the certificate states) with the trusted list, but nothing checks that `subject.key_id` is the thumbprint of `subject.public_key`. Signatures are checked against `subject.public_key`. A self-signed "root" carrying an attacker key and the trusted root's key id therefore verifies, and so does any chain or self-contained token under it. Reproduced: `verify_chain([leaf, forged_root], [trusted_kid]).valid is True`, and `KeyChainService.verify_token` accepts a token with `*` capabilities for an agent that does not exist (the subject re-check at `keychain/service.py:1105` skips unknown agents). Trusted root key ids are public (`/.well-known/keychain/roots.json`), so anyone can do this offline. The IAC-Bus integration guide tells the bus to verify exactly this way. Tests: `tests/test_review_findings.py`. Fix: `verify_chain` computes each certificate's key id from `subject.public_key`, refuses a declared `key_id` that differs, checks issuer links and root trust on the computed id; `verify_token` checks the header `kid` against the verifying key. |
| F2 | High, **fixed in `028af51`** | `keychain/service.py:938-955`, `:253-263`, `:216-237` | **Root revocation does not take effect.** `revoke_root` writes a revocation row only. The root stays in `trusted_root_key_ids()` and in JWKS, so an authority-signed token signed by the revoked root still verifies through the service, and `mint_agent` keeps minting under it. Self-contained tokens are caught, because the root certificate's key id is in the revoked set. Reproduced in `tests/test_review_findings.py`. Fix: revoked roots are left out of `trusted_root_key_ids()`, JWKS and `/.well-known/keychain/roots.json`; minting and token issuance under them raise `RevokedError` (403). An offline verifier that pinned the root must still remove it itself. |
| F3 | High (for Patronus), **fixed in `b050ac0`** (see section 5) | `keychain/tokens.py:117`, `:191-310`; `server.py:27-29`, `:316` | **No replay protection and no use accounting.** Tokens are bearer credentials: a `jti` is generated but never recorded or checked anywhere, there is no proof of possession, no nonce, no use count and no budget. Offline verifiers see revocation only through a callable they must supply, and `GET /revocations` is behind the operator token (not in `OPEN_PATHS`) and unsigned, so a relying party has no authenticated, fresh revocation state of its own. |
| F4 | Medium | `keychain/canonical.py:293-319`, `:278-286` | **The canonical JSON is not the RFC 8785 subset Patronus signs.** It allows `null` and integers of any size, sorts keys by code point instead of UTF-16 code units (`{"\ue000":1,"\U0001F600":2}` comes out in the wrong order), and a lone surrogate raises `UnicodeEncodeError` rather than a `ValidationError`. `b64u_decode` is lenient: `b64u_decode("AA!!AA")` returns three bytes, and non-zero trailing bits are accepted, so one signature or key has several textual forms. The kc1 format is internally consistent; it is not interoperable with `packages/contracts`. |
| F5 | Medium, **partly fixed in `a0b6c9c`** (see section 5) | `keychain/service.py:152-214`, `keychain/config.py:65`, `server.py:58-70` | **Roots are server-held and authority is one shared token.** Despite "human-held trust root" in the docs, every root private key is generated and kept (sealed) by the service, and `KEYCHAIN_AUTO_BOOTSTRAP_ROOT` creates one on start. Every mutating endpoint is authorised by a single operator bearer token (compared with `!=`, not constant time, `server.py:66`); with no token configured, all endpoints, mint and revoke included, are anonymous (`server.py:61-63`). A caller with the token can mint under any parent whose key is in custody. ROADMAP M1 lists externally held roots as not done. |
| F6 | Low | `keychain_cli.py:129` | `mint --out` writes the identity document, which contains the private JWK for `custody=agent`, with the process umask (typically 0644). |
| F7 | Low | `keychain/capabilities.py:390-398` | A non-string capability inside a presented chain raises `AttributeError` out of `verify_chain`/`verify_token` instead of returning an error; over HTTP that is a 500. |
| F8 | Low | `keychain/service.py:654`, `:746` | Mint is check-then-insert; two concurrent mints of one handle are stopped by the UNIQUE constraint but the loser gets an unhandled `IntegrityError` (500), not the documented `409`. |

Things that hold up (facts, from reading and the existing tests): Ed25519 only,
no algorithm negotiation; certificates sign every field but `signature`;
attenuation is enforced at issue *and* at verification on every link; a
certificate cannot outlive its issuer; sealed keys are bound to their key id by
AAD; custody=agent never stores the private half; revoking an agent drops its
sealed key and cascades; the vendorable subset has no repository imports, and a
test enforces it.

## 4. What Patronus can reuse, and what must change (opinions)

Patronus needs (PATRONUS.md sections 5.2, 6, 7): owner-held root keys, signed
`Mandate` records in the shared contracts format, a check immediately before
acting (signature, digest of the action, expiry, revocation, remaining uses and
budget) and an atomic reserve of the use.

**Reuse**
- The Ed25519 plumbing in `keychain/keys.py` and the `KeyWrapper` (AES-GCM with
  AAD) for any key the executor side must hold.
- The attenuation model in `keychain/capabilities.py`: "a child never exceeds
  its parent" is the same rule a delegated `Mandate` (`parent`, `depth`) needs.
- The habit of negative security tests (tamper, escalate, forge) and the
  vendorable-subset test.
- Cascading revocation, as a pattern for revoking a mandate and its children.

**Must change before Patronus relies on it**
1. ~~Fix F1~~: done in `028af51` (no wire-format change).
2. ~~Fix F2~~: done in `028af51`.
3. Sign Patronus records with the contracts rules, not kc1 canonical JSON (F4).
   KC-2 adds `keychain/patronus.py` for that, separate from kc1 so existing
   certificates keep verifying.
4. ~~Mandates need single use, use counts and budgets with an atomic reserve, and
   a fresh, authenticated revocation state checked before consequential actions
   (F3).~~ Done in KC-3 (`b050ac0`).
5. Roots must be able to live off the server (F5). For Patronus the owner's key
   signs mandates on the owner's device; KeyChain verifies but must not be able
   to mint in the owner's name.
6. Per-caller authorisation instead of one operator token (F5, open);
   ~~constant-time token comparison, refusal to start without a token outside
   development~~ done in `a0b6c9c`.

Whether KeyChain stays the mandate verifier or is replaced by Biscuit is KC-4;
this review does not prejudge it.

## 5. Update, 2026-12-23: F3 and F5

**F3, fixed in `b050ac0` (rung KC-3).** `keychain/store.py` has a
`mandate_uses` ledger keyed by mandate or grant digest; `reserve_use` is one
conditional `UPDATE ... WHERE used + reserved < max_uses`, so concurrent spends
against one remaining use give exactly one success
(`tests/test_kc3_ledger.py::TestStoreLedger`). `commit_effect` spends a grant
and records the civic-lab effect, with UNIQUE request, grant id and
(polity, motion, slot), in one transaction; `keychain/civic_lab.py` records
each issued grant id (its `jti`) and refuses a second effect with
`ALREADY_CAST`. `keychain/revocation.py` signs the complete revocation state as
`keychain/RevocationSnapshot+jws` with a trust-root key, served at
`GET /revocations/snapshot`; `verify_snapshot` refuses one older than 60 s (or
a configured bound) with `STATUS_UNKNOWN`. The civic-lab verifier applies the
same bound to status evidence. Still true: kc1 capability tokens themselves
remain bearer credentials with no proof of possession; the ledger counts uses
of mandates and grants, not of kc1 tokens.

**F5, partly fixed in `a0b6c9c`.** `server.py` refuses to start when
`KEYCHAIN_API_TOKEN` is empty unless `KEYCHAIN_ALLOW_ANONYMOUS=1` is set, logs
loudly when it is, and compares the bearer with `hmac.compare_digest`
(`tests/test_server_http.py::TestAuth`). Open: roots are still server-held and
authority is still one shared operator token rather than per-caller.
