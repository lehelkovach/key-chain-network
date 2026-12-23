# Patronus ladder for KeyChain

The KeyChain rungs of the Patronus roadmap. Source of the rung text:
`ROADMAP.md`, section "KeyChain", in
[computenet-cloud](https://github.com/lehelkovach/computenet-cloud).
Design context: `PATRONUS.md` sections 5.2 (executor trust
boundary), 6 (contracts) and 7 (consent flow) in the same repository.

Status as of 2026-12-23 (KC-3 and the civic-lab HTTP rung), on branch `claude/human-key-keychain-security-cykrqq`. "Done" means the exit test is in
this repository and passes; it does not mean reviewed or merged.

| Rung | What | Exit (test) | MVP | Status |
|---|---|---|---|---|
| KC-1 | Review the implementation branch; record its design and test results | 502 tests pass in isolation; a written review of key handling and revocation | 1.0 | **done**: [review](../reviews/2026-12-17-patronus-review.md). 502 passed on `6ed0e81`; findings F1 (forged root accepted) and F2 (root revocation ineffective) reproduced in `tests/test_review_findings.py` and **fixed in `028af51`** |
| KC-2 | A Patronus mandate profile matching `packages/contracts` | KeyChain verifies the shared vectors (PT-C2) | 1.0 | **done**: `keychain/patronus.py`, `tests/test_patronus.py`. All five vectors reproduce byte for byte (canonical text, digest, signing bytes, signature); Python-signed records verify with the JS `verifyRecord`. Full JSON Schema validation of each record type is not ported |
| KC-3 | Atomic reserve and spend; revocation freshness | Two simultaneous spends give one success; a stale revocation state refuses consequential actions | 1.0 | **done**: `mandate_uses`/`civic_effects` ledger in `keychain/store.py`, `keychain/revocation.py`, `GET /revocations/snapshot`. Exit tests in `tests/test_kc3_ledger.py`: `TestStoreLedger::test_concurrent_spends_against_one_remaining_give_exactly_one_success`, `TestStoreEffects::test_concurrent_consumers_of_one_grant_commit_one_effect`, `TestCivicLabOnTheSqliteLedger::test_concurrent_consumers_of_one_grant_yield_one_effect`, `TestRevocationSnapshot::test_a_stale_snapshot_is_status_unknown`; and in `tests/test_civic_lab.py`: `TestReviewGates::test_stale_status_evidence_is_status_unknown`, `TestReviewGates::test_a_spent_grant_is_already_cast_on_verification` |
| CL-HTTP | The civic-lab/0.1 flow over the network: `authorize`, `consume`, `authorize-read`, issuer document, persisted issuer registry and lab status store | The HumanKey vector receipt yields a grant over HTTP, is consumed once, replays idempotently, and the retired issuer is refused | 1.0 | **done**: `server.py` `/civic/*` routes, `keychain/civic_adapters.py`, `scripts/civic_lab_smoke.sh` (42 checks green). Exit tests in `tests/test_civic_http.py`: `TestAuthorize::test_the_humankey_vector_receipt_yields_a_grant_over_http`, `TestConsume::test_a_grant_is_consumed_once_and_replays_return_the_original`, `TestConsume::test_a_replay_claiming_a_different_outcome_is_409_already_cast`, `TestAuthorize::test_a_retired_issuer_is_revoked`, `TestAuthorize::test_stale_status_is_503_status_unknown`. Per-caller auth is still the shared operator token |
| KC-4 | Compare with Biscuit on the same vectors | A short report: keep, adopt or wrap | 2.0 | open |

## Suggested next steps (opinion)

1. ~~KC-3~~: done as suggested: one conditional `UPDATE ... WHERE used +
   reserved < max_uses` keyed by the mandate or grant digest, plus a signed
   `keychain/RevocationSnapshot+jws` refused after 60 s. Still to decide:
   whether the snapshot should also be served unauthenticated (it names
   revoked agents), and the revocation consistency model once the civic-lab
   status store is a separate service.
2. KC-4 next, so the comparison covers attenuation, revocation and use
   accounting, not just signatures.
3. ~~The civic-lab/0.1 adapter is offline only~~: the HTTP rung is done
   (`docs/CIVIC-LAB-ADAPTER.md`, "HTTP surface"). Next on that side: a
   GovernChain credential scoped to the three civic routes instead of the
   shared operator token, and dropping `diagnostic` from denials for
   non-operators once that exists.
