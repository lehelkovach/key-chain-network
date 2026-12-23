"""The civic-lab adapter's persistent dependencies: the SQLite issuer registry
and lab status store, and the HTTP status reader against a fake service.

The in-memory fixtures in ``keychain.civic_lab`` define the contract; these
tests prove the production-shaped implementations honour it, and that the
full fixture runs with them plugged into the same ``Context``.
"""

import json

import pytest

from keychain import civic_adapters as ca
from keychain import civic_lab as cl
from keychain import keys
from keychain.errors import ConflictError, NotFoundError, ValidationError
from keychain.jws import key_id_of

from tests.test_civic_lab import (
    ADMISSION_EPOCH,
    CREDENTIAL_EPOCH,
    HUMANKEY,
    KEYCHAIN,
    NOW,
    POLITY,
    SLOT,
    SUBJECT,
    Lab,
    ballot,
    denied,
)


def descriptor(private_key, issuer=HUMANKEY, typ=cl.TYP_CONTROLLER_RECEIPT):
    return cl.issuer_descriptor(issuer, typ, private_key.public_key()).to_dict()


class TestStoreIssuers:
    def test_insert_is_idempotent_for_an_identical_row(self, store):
        key = keys.generate_private_key().public_key()
        jwk = cl.issuer_descriptor(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, key).public_jwk
        first = store.insert_civic_issuer(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, key_id_of(key), jwk)
        second = store.insert_civic_issuer(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, key_id_of(key), jwk)
        assert first == second
        assert first["public_jwk"] == jwk
        assert first["retired"] is False
        assert len(store.list_civic_issuers()) == 1

    def test_retiring_covers_every_type_the_kid_signs_and_is_final(self, store):
        key = keys.generate_private_key().public_key()
        kid = key_id_of(key)
        jwk = cl.issuer_descriptor(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, key).public_jwk
        store.insert_civic_issuer(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid, jwk)
        store.insert_civic_issuer(HUMANKEY, cl.TYP_READ_MANDATE, kid, jwk)
        retired = store.retire_civic_issuer_key(kid)
        assert [row["typ"] for row in retired] == [cl.TYP_CONTROLLER_RECEIPT, cl.TYP_READ_MANDATE]
        assert all(row["retired"] and row["retired_at"] for row in retired)
        assert store.list_civic_issuers(include_retired=False) == []
        # Retiring again is harmless and keeps the first retired_at.
        again = store.retire_civic_issuer_key(kid)
        assert [row["retired_at"] for row in again] == [row["retired_at"] for row in retired]
        with pytest.raises(ConflictError) as info:
            store.insert_civic_issuer(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid, jwk)
        assert info.value.conflict_code == "ISSUER_RETIRED"

    def test_retiring_an_unknown_kid_is_not_found(self, store):
        with pytest.raises(NotFoundError):
            store.retire_civic_issuer_key("nope")


class TestStoreStatus:
    def test_subject_status_upserts(self, store):
        row = store.upsert_civic_subject_status(POLITY, SUBJECT, 3, 2, SLOT, NOW)
        assert row["revoked"] is False and row["suspended"] is False
        row = store.upsert_civic_subject_status(POLITY, SUBJECT, 4, 2, SLOT, NOW + 1, suspended=True)
        assert row["credential_epoch"] == 4 and row["suspended"] is True
        assert store.get_civic_subject_status(POLITY, "nobody") is None

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"credential_epoch": True},
            {"admission_epoch": -1},
            {"as_of": "1800000060"},
            {"eligibility_slot": ""},
        ],
    )
    def test_malformed_subject_status_is_refused(self, store, kwargs):
        fields = {"credential_epoch": 3, "admission_epoch": 2, "eligibility_slot": SLOT, "as_of": NOW}
        fields.update(kwargs)
        with pytest.raises(ValidationError):
            store.upsert_civic_subject_status(POLITY, SUBJECT, **fields)

    def test_mandate_status_upserts(self, store):
        assert store.get_civic_mandate_status("mandate-1") is None
        row = store.upsert_civic_mandate_status("mandate-1", NOW)
        assert row["revoked"] is False
        row = store.upsert_civic_mandate_status("mandate-1", NOW + 5, revoked=True)
        assert row["revoked"] is True and row["as_of"] == NOW + 5
        with pytest.raises(ValidationError):
            store.upsert_civic_mandate_status("mandate-1", -1)


class TestStoreIssuerRegistry:
    @pytest.fixture
    def registry(self, store):
        return ca.StoreIssuerRegistry(store)

    def test_a_descriptor_resolves_until_its_kid_is_retired(self, registry):
        private_key = keys.generate_private_key()
        row = registry.add_descriptor(descriptor(private_key))
        kid = row["kid"]
        resolved, denial = registry.resolve(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid)
        assert denial is None
        assert key_id_of(resolved) == kid
        assert registry.lookup(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid)["retired"] is False
        registry.retire_key(kid)
        resolved, denial = registry.resolve(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid)
        assert resolved is None and denial.reason_code == cl.REVOKED
        # Historical verification can still see the key.
        assert registry.lookup(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid)["retired"] is True

    def test_an_unknown_key_is_invalid_schema(self, registry):
        resolved, denial = registry.resolve(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, "nope")
        assert resolved is None and denial.reason_code == cl.INVALID_SCHEMA

    def test_a_key_is_trusted_for_its_type_and_issuer_only(self, registry):
        private_key = keys.generate_private_key()
        kid = registry.add_descriptor(descriptor(private_key))["kid"]
        assert registry.lookup(HUMANKEY, cl.TYP_READ_MANDATE, kid) is None
        assert registry.lookup("someone-else", cl.TYP_CONTROLLER_RECEIPT, kid) is None

    def test_operators_cannot_register_a_grant_key(self, registry):
        private_key = keys.generate_private_key()
        with pytest.raises(ValidationError, match="does not trust external grant keys"):
            registry.add_descriptor(descriptor(private_key, issuer=KEYCHAIN, typ=cl.TYP_GRANT))
        assert registry.list() == []

    def test_a_bad_descriptor_is_refused_before_it_is_stored(self, registry):
        record = descriptor(keys.generate_private_key())
        record["kid"] = key_id_of(keys.generate_private_key().public_key())
        with pytest.raises(ValidationError):
            registry.add_descriptor(record)
        assert registry.list() == []

    def test_a_pinned_key_resolves_without_being_stored(self, registry):
        private_key = keys.generate_private_key()
        kid = registry.pin(KEYCHAIN, cl.TYP_GRANT, private_key.public_key())
        resolved, denial = registry.resolve(KEYCHAIN, cl.TYP_GRANT, kid)
        assert denial is None and key_id_of(resolved) == kid
        assert registry.list() == []

    def test_a_tampered_stored_key_is_not_trusted(self, registry, store):
        """Defence in depth: a row whose JWK no longer matches its kid resolves
        to nothing rather than to the wrong key."""
        private_key = keys.generate_private_key()
        kid = registry.add_descriptor(descriptor(private_key))["kid"]
        other = cl.issuer_descriptor(
            HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, keys.generate_private_key().public_key()
        ).public_jwk
        store._execute(
            "UPDATE civic_issuers SET public_jwk = ? WHERE kid = ?",
            (json.dumps(other, sort_keys=True), kid),
        )
        assert registry.lookup(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid) is None


class TestFixtureOnTheStoreAdapters:
    """The whole civic-lab fixture with every persistent dependency plugged in."""

    @pytest.fixture
    def lab(self, store):
        lab = Lab()
        registry = ca.StoreIssuerRegistry(store)
        registry.add_descriptor(descriptor(lab.humankey_key))
        registry.add_descriptor(descriptor(lab.humankey_key, typ=cl.TYP_READ_MANDATE))
        registry.pin(KEYCHAIN, cl.TYP_GRANT, lab.keychain_key.public_key())
        lab.issuers = lab.ctx.issuers = registry
        store.upsert_civic_subject_status(
            POLITY, SUBJECT, CREDENTIAL_EPOCH, ADMISSION_EPOCH, SLOT, NOW
        )
        store.upsert_civic_mandate_status("mandate-1", NOW)
        # lab.status stays the in-memory reader its helpers write to; the
        # context reads from the store.
        lab.ctx.status = ca.StoreStatusReader(store)
        lab.ledger = lab.ctx.ledger = store
        return lab

    def test_the_positive_case_records_one_effect(self, lab, store):
        outcome = lab.cast()
        assert isinstance(outcome, cl.Outcome), outcome
        assert store.count_effects() == 1

    def test_a_retired_issuer_denies_the_next_receipt(self, lab):
        lab.issuers.retire_key(key_id_of(lab.humankey_key.public_key()))
        denied(cl.verify_controller(ballot(), lab.receipt(), lab.ctx), cl.REVOKED)

    def test_a_subject_the_store_does_not_know_is_status_unknown(self, lab):
        action = ballot(subject="member-z")
        denied(cl.verify_controller(action, lab.receipt(action), lab.ctx), cl.STATUS_UNKNOWN)

    def test_stale_store_evidence_is_status_unknown(self, lab, store):
        store.upsert_civic_subject_status(
            POLITY, SUBJECT, CREDENTIAL_EPOCH, ADMISSION_EPOCH, SLOT, NOW - 61
        )
        denied(cl.verify_controller(ballot(), lab.receipt(), lab.ctx), cl.STATUS_UNKNOWN)

    def test_a_suspended_subject_is_revoked(self, lab, store):
        store.upsert_civic_subject_status(
            POLITY, SUBJECT, CREDENTIAL_EPOCH, ADMISSION_EPOCH, SLOT, NOW, suspended=True
        )
        denied(cl.verify_controller(ballot(), lab.receipt(), lab.ctx), cl.REVOKED)

    def test_a_read_mandate_denies_once_the_store_marks_it_revoked(self, lab, store):
        actor = {"actorKind": "agent", "agent": "agent-x"}
        granted = cl.authorize_read(actor, lab.mandate(), "reasons@9", lab.ctx)
        assert isinstance(granted, cl.GrantedRead), granted
        store.upsert_civic_mandate_status("mandate-1", NOW, revoked=True)
        denied(cl.authorize_read(actor, lab.mandate(), "reasons@9", lab.ctx), cl.REVOKED)


SUBJECT_DOCUMENT = {
    "polity": POLITY,
    "subject": SUBJECT,
    "credentialEpoch": CREDENTIAL_EPOCH,
    "admissionEpoch": ADMISSION_EPOCH,
    "eligibilitySlot": SLOT,
    "revoked": False,
    "suspended": False,
    "asOf": NOW,
}


class FakeStatusService:
    """Records the URLs asked for and answers from a script."""

    def __init__(self, status=200, body=None, error=None):
        self.status = status
        self.body = body
        self.error = error
        self.urls = []

    def __call__(self, url, timeout):
        self.urls.append((url, timeout))
        if self.error is not None:
            raise self.error
        body = self.body
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        return self.status, body if body is not None else b""


class TestHttpStatusReader:
    def reader(self, fake, **kwargs):
        return ca.HttpStatusReader("https://humankey.example/status/", fetch=fake, **kwargs)

    def test_a_good_subject_document_becomes_a_status(self):
        fake = FakeStatusService(body=SUBJECT_DOCUMENT)
        status = self.reader(fake, timeout=1.5).subject_status(POLITY, SUBJECT)
        assert isinstance(status, cl.SubjectStatus)
        assert (status.credential_epoch, status.admission_epoch, status.eligibility_slot) == (
            CREDENTIAL_EPOCH, ADMISSION_EPOCH, SLOT,
        )
        assert status.as_of == NOW and status.revoked is False and status.suspended is False
        assert fake.urls == [("https://humankey.example/status/subjects/coop-a/member-b", 1.5)]

    def test_path_segments_are_percent_encoded(self):
        fake = FakeStatusService(status=404)
        self.reader(fake).subject_status("co op/a", "m#b")
        self.reader(fake).mandate_status("m/1")
        assert fake.urls[0][0] == "https://humankey.example/status/subjects/co%20op%2Fa/m%23b"
        assert fake.urls[1][0] == "https://humankey.example/status/mandates/m%2F1"

    def test_a_good_mandate_document_becomes_a_status(self):
        fake = FakeStatusService(body={"mandateId": "mandate-1", "revoked": True, "asOf": NOW})
        status = self.reader(fake).mandate_status("mandate-1")
        assert isinstance(status, cl.MandateStatus)
        assert status.revoked is True and status.as_of == NOW

    @pytest.mark.parametrize(
        "fake",
        [
            FakeStatusService(status=404),
            FakeStatusService(status=500, body={"error": "boom"}),
            FakeStatusService(status=200, body=b"not json"),
            FakeStatusService(status=200, body=b"\xff\xfe"),
            FakeStatusService(error=OSError("connection refused")),
            FakeStatusService(error=TimeoutError("timed out")),
            FakeStatusService(body=dict(SUBJECT_DOCUMENT, extra=1)),
            FakeStatusService(body={k: v for k, v in SUBJECT_DOCUMENT.items() if k != "asOf"}),
            FakeStatusService(body=dict(SUBJECT_DOCUMENT, subject="member-c")),
            FakeStatusService(body=dict(SUBJECT_DOCUMENT, credentialEpoch="3")),
            FakeStatusService(body=dict(SUBJECT_DOCUMENT, revoked="no")),
            FakeStatusService(body=dict(SUBJECT_DOCUMENT, eligibilitySlot="")),
            FakeStatusService(body=[SUBJECT_DOCUMENT]),
        ],
    )
    def test_anything_but_an_exact_document_reads_as_unknown(self, fake):
        assert self.reader(fake).subject_status(POLITY, SUBJECT) is None

    @pytest.mark.parametrize(
        "body",
        [
            {"mandateId": "other", "revoked": False, "asOf": NOW},
            {"mandateId": "mandate-1", "revoked": 0, "asOf": NOW},
            {"mandateId": "mandate-1", "revoked": False, "asOf": -1},
            {"mandateId": "mandate-1", "revoked": False, "asOf": NOW, "x": 1},
        ],
    )
    def test_an_inexact_mandate_document_reads_as_unknown(self, body):
        assert self.reader(FakeStatusService(body=body)).mandate_status("mandate-1") is None

    def test_the_base_url_must_be_http(self):
        with pytest.raises(ValidationError):
            ca.HttpStatusReader("humankey.example", fetch=FakeStatusService())

    def test_the_verifier_denies_with_status_unknown_when_the_service_is_down(self):
        lab = Lab()
        lab.ctx.status = self.reader(FakeStatusService(error=OSError("down")))
        denied(cl.verify_controller(ballot(), lab.receipt(), lab.ctx), cl.STATUS_UNKNOWN)
        assert lab.ledger.count_effects() == 0

    def test_the_verifier_accepts_a_fresh_remote_status(self):
        lab = Lab()
        lab.ctx.status = self.reader(FakeStatusService(body=SUBJECT_DOCUMENT))
        verified = cl.verify_controller(ballot(), lab.receipt(), lab.ctx)
        assert isinstance(verified, cl.VerifiedController), verified
