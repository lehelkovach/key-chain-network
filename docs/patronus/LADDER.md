# Patronus ladder for KeyChain

The KeyChain rungs of the Patronus roadmap. Source of the rung text:
`ROADMAP.md`, section "KeyChain", in
[computenet-cloud](https://github.com/lehelkovach/computenet-cloud).
Design context: `PATRONUS.md` sections 5.2 (executor trust
boundary), 6 (contracts) and 7 (consent flow) in the same repository.

Status as of 2026-12-17, on branch `patronus`. "Done" means the exit test is in
this repository and passes; it does not mean reviewed or merged.

| Rung | What | Exit (test) | MVP | Status |
|---|---|---|---|---|
| KC-1 | Review the implementation branch; record its design and test results | 502 tests pass in isolation; a written review of key handling and revocation | 1.0 | **done**: [review](../reviews/2026-12-17-patronus-review.md). 502 passed on `6ed0e81`; findings F1 (forged root accepted) and F2 (root revocation ineffective) reproduced as strict-xfail tests in `tests/test_review_findings.py` and **not fixed** |
| KC-2 | A Patronus mandate profile matching `packages/contracts` | KeyChain verifies the shared vectors (PT-C2) | 1.0 | **done**: `keychain/patronus.py`, `tests/test_patronus.py`. All five vectors reproduce byte for byte (canonical text, digest, signing bytes, signature); Python-signed records verify with the JS `verifyRecord`. Full JSON Schema validation of each record type is not ported |
| KC-3 | Atomic reserve and spend; revocation freshness | Two simultaneous spends give one success; a stale revocation state refuses consequential actions | 1.0 | open. Nothing in KeyChain counts uses or budgets today (review F3) |
| KC-4 | Compare with Biscuit on the same vectors | A short report: keep, adopt or wrap | 2.0 | open |

## Suggested next steps (opinion)

1. Before KC-3: fix F1 (bind `subject.key_id` to the thumbprint of
   `subject.public_key`) and F2 (a revoked root leaves the trusted set and JWKS
   and cannot mint), removing the xfail markers in the same change.
2. KC-3: a mandate use ledger with an atomic reserve (a single conditional
   `UPDATE ... WHERE remaining > 0` or equivalent), keyed by the mandate digest,
   plus a signed revocation snapshot with an issue time that a verifier refuses
   when older than a stated bound.
3. KC-4 after KC-3, so the comparison covers attenuation, revocation and use
   accounting, not just signatures.
