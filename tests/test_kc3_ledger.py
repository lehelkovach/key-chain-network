"""Rung KC-3: atomic reserve and spend, revocation freshness (review finding F3).

Exit criteria from docs/patronus/LADDER.md: two simultaneous spends give one
success; a stale revocation state refuses consequential actions. The civic-lab
replay rule (one effect per grant, request and slot) runs here against the
SQLite ledger as well as the in-memory one.
"""

import threading

import pytest

from keychain import civic_lab as cl
from keychain import keys, revocation
from keychain.errors import ConflictError, RevokedError, ValidationError
from keychain.jws import sign_compact
from keychain.store import KeyChainStore

from tests.test_civic_lab import Lab, ballot, denied

NOW = 1800000060


def concurrent(count, target):
    barrier = threading.Barrier(count)
    results = []
    lock = threading.Lock()

    def run():
        barrier.wait()
        outcome = target()
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=run) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


class TestStoreLedger:
    def test_concurrent_spends_against_one_remaining_give_exactly_one_success(self, store):
        store.register_mandate("mandate-digest", max_uses=1)
        results = concurrent(32, lambda: store.reserve_use("mandate-digest"))
        assert results.count(True) == 1
        assert results.count(False) == 31
        assert store.remaining_uses("mandate-digest") == 0

    def test_concurrent_spends_against_a_budget_never_exceed_it(self, store):
        store.register_mandate("budget", max_uses=5)
        results = concurrent(32, lambda: store.reserve_use("budget"))
        assert results.count(True) == 5
        assert store.remaining_uses("budget") == 0

    def test_a_reservation_can_be_committed_or_released(self, store):
        assert store.reserve_use("m", max_uses=2)
        assert store.remaining_uses("m") == 1
        store.release_use("m")
        assert store.remaining_uses("m") == 2
        assert store.reserve_use("m")
        store.commit_use("m")
        assert store.remaining_uses("m") == 1
        with pytest.raises(ConflictError) as info:
            store.commit_use("m")
        assert info.value.conflict_code == "NOT_RESERVED"

    def test_registering_twice_keeps_the_first_budget(self, store):
        store.register_mandate("m", max_uses=1)
        store.register_mandate("m", max_uses=99)
        assert store.remaining_uses("m") == 1
        assert store.remaining_uses("unknown") is None

    def test_a_bad_budget_is_refused(self, store):
        with pytest.raises(ValidationError):
            store.register_mandate("m", max_uses=0)

    def test_the_file_backed_store_has_the_same_atomicity(self, tmp_path):
        with KeyChainStore(str(tmp_path / "ledger.db")) as store:
            store.register_mandate("m", max_uses=1)
            assert concurrent(16, lambda: store.reserve_use("m")).count(True) == 1


class TestStoreEffects:
    def commit(self, store, request="req-007", grant_id="grant-1", slot="coop-a|m@2|slot-b",
               digest="d1", effect_id="e-1"):
        return store.commit_effect(request, grant_id, slot, digest, effect_id, NOW)

    def test_an_effect_spends_its_grant_in_the_same_transaction(self, store):
        effect = self.commit(store)
        assert effect["request"] == "req-007"
        assert store.remaining_uses("grant-1") == 0
        assert store.count_effects() == 1

    def test_the_same_grant_cannot_produce_a_second_effect(self, store):
        self.commit(store)
        with pytest.raises(ConflictError) as info:
            self.commit(store, request="req-008", slot="other", effect_id="e-2")
        assert info.value.conflict_code == "GRANT_CONSUMED"
        assert store.count_effects() == 1

    def test_the_same_request_cannot_be_consumed_twice(self, store):
        self.commit(store)
        with pytest.raises(ConflictError) as info:
            self.commit(store, grant_id="grant-2", slot="other", effect_id="e-2")
        assert info.value.conflict_code == "REQUEST_CONSUMED"
        # The losing transaction rolled back: grant-2 was not spent.
        assert store.remaining_uses("grant-2") in (None, 1)
        assert store.count_effects() == 1

    def test_the_same_slot_cannot_vote_twice(self, store):
        self.commit(store)
        with pytest.raises(ConflictError) as info:
            self.commit(store, request="req-008", grant_id="grant-2", effect_id="e-2")
        assert info.value.conflict_code == "SLOT_CONSUMED"
        assert store.remaining_uses("grant-2") in (None, 1)
        assert store.count_effects() == 1

    def test_concurrent_consumers_of_one_grant_commit_one_effect(self, store):
        counter = {"n": 0}
        lock = threading.Lock()

        def attempt():
            with lock:
                counter["n"] += 1
                n = counter["n"]
            try:
                self.commit(store, request="req-%d" % n, slot="slot-%d" % n,
                            effect_id="e-%d" % n)
                return True
            except ConflictError:
                return False

        assert concurrent(16, attempt).count(True) == 1
        assert store.count_effects() == 1


class TestCivicLabOnTheSqliteLedger:
    @pytest.fixture
    def lab(self, store):
        lab = Lab()
        lab.ledger = store
        lab.ctx.ledger = store
        return lab

    def test_the_positive_case_records_one_effect(self, lab, store):
        outcome = lab.cast()
        assert isinstance(outcome, cl.Outcome)
        assert store.count_effects() == 1
        assert store.remaining_uses(store.get_effect("req-007")["grant_id"]) == 0

    def test_authorize_records_the_grant_jti_before_consumption(self, lab, store):
        grant = lab.grant()
        assert store.remaining_uses(grant.grant_id) == 1

    def test_replaying_the_same_grant_returns_the_original_outcome(self, lab, store):
        grant = lab.grant()
        first = lab.cast(grant=grant)
        second = lab.cast(grant=grant)
        assert second.to_dict() == first.to_dict()
        assert store.count_effects() == 1
        denied(cl.verify_grant(ballot(), grant.jws, lab.current_status(), lab.ctx),
               cl.ALREADY_CAST)

    def test_a_second_request_from_the_same_slot_is_already_cast(self, lab, store):
        assert isinstance(lab.cast(), cl.Outcome)
        again = ballot(request="req-009")
        denied(lab.cast(again, lab.grant(again, lab.receipt(again, receipt_id="rcpt-2"))),
               cl.ALREADY_CAST)
        assert store.count_effects() == 1

    def test_concurrent_consumers_of_one_grant_yield_one_effect(self, lab, store):
        grant = lab.grant()
        status = lab.current_status()
        results = concurrent(8, lambda: cl.consume(ballot(), grant.jws, status, lab.ctx))
        assert all(isinstance(result, cl.Outcome) for result in results), results
        assert len({result.effect_id for result in results}) == 1
        assert store.count_effects() == 1


class TestRevocationSnapshot:
    def test_a_fresh_snapshot_verifies_and_lists_revocations(self, service):
        minted = service.mint_agent({"brand": "cursor", "repo_locale": "iac-bus",
                                     "role": "worker"})
        service.revoke_agent(minted.agent["logical_handle"], reason="test")
        issued = service.revocation_snapshot(now=NOW)
        assert issued["typ"] == revocation.TYP_SNAPSHOT
        assert issued["count"] == 1
        result = service.verify_revocation_snapshot(issued["snapshot"], now=NOW + 30)
        assert result.valid, result.errors
        assert result.age_seconds == 30
        assert result.is_revoked(agent_uuid=minted.agent["agent_uuid"])
        assert result.is_revoked(key_id=minted.agent["key_id"])
        assert not result.is_revoked(key_id="someone-else")

    def test_a_stale_snapshot_is_status_unknown(self, service):
        issued = service.revocation_snapshot(now=NOW)
        at_bound = service.verify_revocation_snapshot(issued["snapshot"], now=NOW + 60)
        assert at_bound.valid
        stale = service.verify_revocation_snapshot(issued["snapshot"], now=NOW + 61)
        assert not stale.valid
        assert stale.reason_code == cl.STATUS_UNKNOWN
        with pytest.raises(ValidationError):
            stale.is_revoked(key_id="anything")

    def test_the_bound_is_configurable(self, service):
        issued = service.revocation_snapshot(now=NOW)
        assert service.verify_revocation_snapshot(issued["snapshot"], now=NOW + 61,
                                                  max_age_seconds=120).valid
        assert not service.verify_revocation_snapshot(issued["snapshot"], now=NOW + 1,
                                                      max_age_seconds=0).valid

    def test_a_snapshot_from_the_future_is_not_trusted(self, service):
        issued = service.revocation_snapshot(now=NOW + 600)
        result = service.verify_revocation_snapshot(issued["snapshot"], now=NOW)
        assert not result.valid and result.reason_code == cl.STATUS_UNKNOWN

    def test_a_tampered_snapshot_is_invalid(self, service):
        issued = service.revocation_snapshot(now=NOW)
        head, payload, sig = issued["snapshot"].split(".")
        forged_payload = revocation.build_snapshot(service.store, "root:test-root", NOW)
        forged_payload["count"] = 99  # claims revocations that were never signed
        from keychain.canonical import b64u_encode
        from keychain.patronus import canonicalize

        forged = "%s.%s.%s" % (head, b64u_encode(canonicalize(forged_payload).encode()), sig)
        result = service.verify_revocation_snapshot(forged, now=NOW)
        assert not result.valid and result.reason_code == cl.INVALID_SCHEMA

    def test_a_snapshot_signed_by_an_unknown_key_is_invalid(self, service):
        stranger = keys.generate_private_key()
        payload = revocation.build_snapshot(service.store, "root:test-root", NOW)
        token = revocation.sign_snapshot(payload, stranger)
        result = service.verify_revocation_snapshot(token, now=NOW)
        assert not result.valid and result.reason_code == cl.INVALID_SCHEMA

    def test_a_token_of_another_type_is_not_a_snapshot(self, service):
        root = service.resolve_root()
        payload = revocation.build_snapshot(service.store, "root:test-root", NOW)
        token = sign_compact(service._root_private_key(root), cl.TYP_GRANT, payload)
        result = service.verify_revocation_snapshot(token, now=NOW)
        assert not result.valid and result.reason_code == cl.INVALID_SCHEMA

    def test_a_revoked_root_cannot_sign_a_snapshot(self, service):
        root = service.resolve_root()
        service.revoke_root(root["name"], reason="compromised")
        with pytest.raises(RevokedError):
            service.revocation_snapshot(now=NOW)

    def test_snapshot_payload_rules(self):
        key = keys.generate_private_key()
        good = {"issuer": "root:x", "issuedAt": NOW, "revokedKeyIds": ["a", "b"],
                "revokedCertIds": [], "revokedAgents": [], "count": 2}
        assert revocation.sign_snapshot(good, key)
        for bad in (
            dict(good, revokedKeyIds=["b", "a"]),
            dict(good, revokedKeyIds=["a", "a"]),
            dict(good, issuedAt=1.5),
            dict(good, extra=1),
        ):
            with pytest.raises(ValidationError):
                revocation.sign_snapshot(bad, key)


class TestSnapshotEndpoint:
    def test_the_snapshot_is_behind_the_operator_token(self, client):
        assert client.get("/revocations/snapshot").status_code == 401

    def test_the_endpoint_returns_a_verifiable_snapshot(self, client, auth_headers, service):
        payload = client.get("/revocations/snapshot", headers=auth_headers).json
        assert payload["typ"] == revocation.TYP_SNAPSHOT
        assert payload["kid"] == service.resolve_root()["key_id"]
        result = service.verify_revocation_snapshot(payload["snapshot"], now=payload["issuedAt"])
        assert result.valid, result.errors
        # Verifiable with nothing but the public JWKS document.
        jwks = {key["kid"]: key for key in client.get("/.well-known/keychain/jwks.json").json["keys"]}
        assert revocation.verify_snapshot(payload["snapshot"], jwks.get, payload["issuedAt"]).valid
