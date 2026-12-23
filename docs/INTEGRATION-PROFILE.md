# Cross-repository contract • civic-lab/0.1

Proposed interoperability fixture, 21 December 2026. No production authority. Keep a single copy here. Clients pin this revision and reject unknown profiles. This is a new adapter boundary, not a claim that existing ACP credentials already implement it.

## One reproducible scenario

A cooperative considering a change in its meeting day wants a readable account of the arguments, the people entitled to decide, and the exact rule applied. An assistant may fetch the public explanation. Only a human member may submit a choice in this simulation. No public election, legal consequence or funds.

1. GovernChain freezes a motion revision, charter, franchise snapshot and deliberation receipt. It allocates a random, single-use request ID and immutable action. Changing any input creates a new action.
2. HumanKey resolves an opaque participant for this polity, verifies a fresh user-verified assertion over the request and issues a controller receipt. A separate admission adapter supplies membership status. Do not send passkeys, biometrics or a global identifier across this boundary.
3. KeyChain verifies receipt issuer, purpose, action, audience, time and revocation. A trusted policy adapter checks standing against the frozen franchise and current suspensions. KeyChain returns a short-lived authorization for this action. An agent identity alone cannot obtain it.
4. GovernChain rechecks status and the active revision on consumption, records a single effect and persists the decision inputs. Export a separate redacted explanation. The lab operator can see choices. This is an **open ballot simulator**.

## Contract fixture

All references are opaque, resolved inside a fixed local fixture registry. Production references would require immutable content bindings and issuer-specific trust policy. Example time is Unix seconds. The following JSON is an unsigned test input. Never treat it as a credential.

```json
{
  "profile": "civic-lab/0.1",
  "request": "req-007",
  "aud": "governchain-lab",
  "polity": "coop-a",
  "action": "ballot.cast",
  "actorKind": "human",
  "subject": "member-b",
  "motion": "meeting-day@2",
  "charter": "charter@1",
  "franchise": "roster@4",
  "deliberation": "reasons@9",
  "choice": "yes",
  "issuedAt": 1800000000,
  "expiresAt": 1800000120
}
```

Use exact keys, strict UTF-8, unique object names, nonempty ASCII fixture identifiers, integer seconds, no coercion or extra fields. Allowed ballot choices are yes, no, abstain. This schema covers ballot.cast only. Define explanation.read separately without subject or choice in the resource and never widen it into a write. Reject unknown actions. Use now=1800000060 for the positive test. Require issuedAt <= now < expiresAt and lifetime 1–120 seconds. These limits are lab parameters.

Define actionDigest as base64url without padding of SHA-256 over UTF-8("civic-lab/0.1/action" + newline + JCS(action)). Use an established [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) implementation. In the lab resolve every revision to fixed fixture bytes before approval. Never rely on mutable labels outside fixtures.

| Record | Required fields beyond profile | Producer → verifier |
|---|---|---|
| ControllerReceipt | issuer, receiptId, subject, polity, request, actionDigest, aud, verifiedAt, expiresAt, credentialEpoch, userVerified | HumanKey → KeyChain |
| Standing | polity, subject, franchise, active, eligibilitySlot, admissionEpoch | GovernChain admission store → policy adapter |
| Grant | issuer, grantId, receiptId, subject, actorKind, polity, request, actionDigest, aud, issuedAt, expiresAt, credentialEpoch, admissionEpoch | KeyChain → GovernChain |
| Outcome | request, effectId, actionDigest, acceptedAt, reasonCode | GovernChain → private caller |

Bind shared fields exactly. Require userVerified=true, current epochs, receipt verified during the action window, receipt expiry no later than action expiry, grant lifetime within both. Verify against configured issuer keys and expected types using a maintained signing library. Reject unsigned network inputs. The first offline fixture uses injected in-memory issuers with no HTTP listener. Keep test trust roots out of deployable builds.

## Required examples for each consumer

| Change from valid case | Expected result |
|---|---|
| Unknown property or profile | INVALID_SCHEMA |
| Change choice after approval, same request | BINDING_MISMATCH |
| Different audience or polity | WRONG_SCOPE |
| Clock equals expiry | EXPIRED |
| Recovered account or suspended member | REVOKED |
| Agent credential for ballot | HUMAN_REQUIRED |
| Status service unavailable | STATUS_UNKNOWN, no write |
| Same accepted request and identical authorized caller/input | Original outcome, one effect |
| New request from same slot for same motion revision | ALREADY_CAST |

Test one failure at a time. A consumed request with different contents is a conflict. Never return a prior outcome to an unauthenticated caller. Reserve request ID, grant ID and (polity, motion revision, eligibilitySlot) with database uniqueness in the same transaction as the effect and outbox. Retry serialization failures using the original request. Discard all writes on validation failure. A remote status check cannot be atomic with a local commit. For this lab use one transactional status store. Specify the revocation consistency model before separating services.

Only synthetic data goes into shared fixtures. Low-entropy choices can be guessed from published digests. Keep per-ballot digests, receipts, slots, status history and correlation IDs private. Public exports include aggregate totals, rule versions, public reasons and approved dissent only.
