# KeyChain implementation handoff

Begin on main. Inspect the [agent branch](https://github.com/lehelkovach/key-chain-network/tree/patronus) and its ACP contract before creating any identity format. Preserve its existing registration contract where compatible. Do not merge unrelated branch work. Treat the [shared profile](INTEGRATION-PROFILE.md) as a new versioned adapter.

## First PR • deterministic verifier and fixtures

Use the repository's runtime when present. For a documentation-only checkout, propose a standalone strict TypeScript library with no database dependency in the verifier. Inject Clock, TrustedIssuerRegistry, SignatureVerifier, StatusReader and PolicyReader. Provide an explicit test-only in-memory implementation. No HTTP server is needed to test the contract.

Proposed public signatures in language-neutral pseudocode:

```text
verifyController(action, receipt, context) -> VerifiedController | Denial
authorize(action, controller, standing, context) -> Grant | Denial
verifyGrant(action, grant, currentStatus, context) -> VerifiedIntent | Denial
authorizeRead(actor, mandate, resource, context) -> GrantedRead | Denial
```

Each Denial has a stable public reason code and a restricted diagnostic reference. VerifiedIntent is an internal value and cannot be deserialized from untrusted input. The relying service owns final consumption.

1. Strictly parse the declared record type and profile. Match trusted issuer, audience, polity and purpose from local configuration. Require a preconfigured key, algorithm and record type. Do not follow key URLs supplied in a token.
2. For the network adapter use an established [JWS](https://www.rfc-editor.org/rfc/rfc7515) library with protected type, algorithm and key ID. Use distinct type values for controller receipts, grants and agent certificates. Document a compatible algorithm after surveying existing ACP keys. Check exact payload bytes against the shared canonical profile. Test key rotation and historical verification separately from current authorization.
3. Recompute action binding. Check the actor kind, receipt, admission epoch, subject, time window and policy. Reject an agent attempting ballot.cast even if it presents a valid read mandate. Emit the shortest permitted expiry. No valid parent may be extended.
4. Implement status checking as a required dependency. Preserve retired verification keys for historical evidence with validity intervals. Explicit revocation or unknown status blocks new effects. Record key lifecycle and signed issuer changes separately from membership.
5. At the consumer, execute the unique insert and effect in one transaction. Use a transactional outbox for subsequent messages. Put an idempotency key on each downstream operation. Never equate log delivery with completion of an external action.

## Second PR • conspicuous usage

Define a separate read-only mandate fixture with issuer, principal, agent, polity, allowed public resource IDs, action=explanation.read, expiry, depth=0 and revocation handle. Enforce exact resource IDs. Show a private activity feed recording actor, resource, time, outcome and revoke option. Revoke a mandate and demonstrate the very next read denied. No choice, credential bytes or private explanation text in the feed.

## Review gates

Implement every contract vector plus wrong record type, unexpected signing key, revoked issuer, failed status lookup and altered resource. Run two concurrent consumers against a real transactional test database and prove one committed effect. Test a crash after commit before delivery and a subsequent retry. Re-run verification of a captured public example with an independent process that imports no issuing code. Retain deterministic vectors for every release.

Suggested scripts to add are `npm test`, `npm run test:contract`, `npm run test:concurrency` and `npm run demo:mandate`. Include a migration rollback test, configuration guide and a typed compatibility report for the existing agent branch. Reject test-only trust roots at startup outside the lab.

## Cross-repository handoff

[Contract and test cases](https://github.com/lehelkovach/key-chain-network/blob/741eee771a89d28a665d9941d0d3a0f1b06b6082/docs/INTEGRATION-PROFILE.md) · [GovernChain](https://github.com/lehelkovach/govern-chain/blob/75f5babb74f8bdd7a266782845c0d6604cbc34ff/docs/SOVEREIGNTY-WHITEPAPER.md) · [HumanKey](https://github.com/lehelkovach/human-key-core/blob/b32a49d5af1538600d44f54417011c709abbef18/docs/SOVEREIGNTY-WHITEPAPER.md)

Use the pinned design snapshots above for context. Read [this project's white paper](SOVEREIGNTY-WHITEPAPER.md) and use the current checkout for implementation. Start with a failing fixture, make the smallest change that passes, then add denial cases. Keep fixture credentials synthetic and record any incompatible interfaces. Report the exact base commit, changed files, commands and results, remaining assumptions and rollback instructions in each implementation PR. A passing simulation is insufficient for production voting.
