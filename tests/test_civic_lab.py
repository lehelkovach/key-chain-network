"""civic-lab/0.1 verifier (docs/INTEGRATION-PROFILE.md, docs/BUILD-HANDOFF.md).

The positive case runs the whole fixture at ``now=1800000060``; then one test
per row of the profile's "Required examples" table, one failure at a time; then
the handoff's review gates (wrong record type, unexpected key, revoked issuer,
failed status lookup, altered resource) and the digest vectors shared with the
other two repositories.

Every key here is generated per test. Nothing is a real credential.
"""

import copy
import json
import os
import threading

import pytest

from keychain import civic_lab as cl
from keychain import jws, keys
from keychain.canonical import b64u_decode, b64u_encode
from keychain.errors import SignatureError, ValidationError
from keychain.patronus import canonicalize

VECTORS_PATH = os.path.join(os.path.dirname(__file__), "vectors", "civic_lab_v0_1.json")
with open(VECTORS_PATH, "r", encoding="utf-8") as _handle:
    VECTORS = json.load(_handle)

NOW = VECTORS["now"]  # 1800000060
BALLOT = next(v for v in VECTORS["vectors"] if v["name"] == "ballot-cast-positive")["action"]
READ = next(v for v in VECTORS["vectors"] if v["name"] == "explanation-read-positive")["action"]

HUMANKEY = "humankey-lab"
KEYCHAIN = "keychain-lab"
AUDIENCE = "governchain-lab"
POLITY = "coop-a"
SUBJECT = "member-b"
SLOT = "slot-b"
CREDENTIAL_EPOCH = 3
ADMISSION_EPOCH = 2
RECEIPT_VERIFIED_AT = 1800000050
RECEIPT_EXPIRES_AT = 1800000110

STANDING = {
    "polity": POLITY,
    "subject": SUBJECT,
    "franchise": "roster@4",
    "active": True,
    "eligibilitySlot": SLOT,
    "admissionEpoch": ADMISSION_EPOCH,
}


def ballot(**overrides):
    action = copy.deepcopy(BALLOT)
    action.update(overrides)
    return action


class Lab:
    """One in-memory fixture: keys, registry, status, policy, ledger, context."""

    def __init__(self, now=NOW):
        self.humankey_key = keys.generate_private_key()
        self.keychain_key = keys.generate_private_key()
        self.clock = cl.FixedClock(now)
        self.issuers = cl.TrustedIssuerRegistry()
        self.issuers.add(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, self.humankey_key.public_key())
        self.issuers.add(HUMANKEY, cl.TYP_READ_MANDATE, self.humankey_key.public_key())
        self.issuers.add(KEYCHAIN, cl.TYP_GRANT, self.keychain_key.public_key())
        self.status = cl.MemoryStatusReader()
        self.set_status()
        self.policy = cl.MemoryPolicyReader()
        self.policy.set_standing(STANDING)
        self.ledger = cl.MemoryLedger()
        self.ctx = cl.Context(
            clock=self.clock,
            issuers=self.issuers,
            status=self.status,
            policy=self.policy,
            audience=AUDIENCE,
            polities=[POLITY],
            signer=cl.GrantSigner(KEYCHAIN, self.keychain_key),
            ledger=self.ledger,
        )

    def set_status(self, **overrides):
        fields = {
            "credential_epoch": CREDENTIAL_EPOCH,
            "admission_epoch": ADMISSION_EPOCH,
            "eligibility_slot": SLOT,
            "as_of": self.clock.now(),
        }
        fields.update(overrides)
        self.status.set_subject(POLITY, SUBJECT, cl.SubjectStatus(**fields))

    def current_status(self):
        return self.status.subject_status(POLITY, SUBJECT)

    def receipt(self, action=None, **overrides):
        fields = {
            "issuer": HUMANKEY,
            "receipt_id": "rcpt-1",
            "verified_at": RECEIPT_VERIFIED_AT,
            "expires_at": RECEIPT_EXPIRES_AT,
            "credential_epoch": CREDENTIAL_EPOCH,
        }
        fields.update(overrides)
        return cl.issue_controller_receipt(self.humankey_key, action=action or ballot(), **fields)

    def mandate(self, agent="agent-x", resources=("reasons@9",), **overrides):
        fields = {
            "issuer": HUMANKEY,
            "mandate_id": "mandate-1",
            "principal": SUBJECT,
            "agent": agent,
            "polity": POLITY,
            "aud": AUDIENCE,
            "resources": list(resources),
            "issued_at": 1800000000,
            "expires_at": 1800003600,
        }
        fields.update(overrides)
        self.status.set_mandate(fields["mandate_id"], cl.MandateStatus(as_of=self.clock.now()))
        return cl.issue_read_mandate(self.humankey_key, **fields)

    def grant(self, action=None, receipt=None):
        action = action or ballot()
        controller = cl.verify_controller(action, receipt or self.receipt(action), self.ctx)
        assert isinstance(controller, cl.VerifiedController), controller
        issued = cl.authorize(action, controller, None, self.ctx)
        assert isinstance(issued, cl.IssuedGrant), issued
        return issued

    def cast(self, action=None, grant=None):
        action = action or ballot()
        grant = grant or self.grant(action)
        return cl.consume(action, grant.jws, self.current_status(), self.ctx)

    def forge_grant(self, payload):
        return jws.sign_compact(self.keychain_key, cl.TYP_GRANT, payload)


@pytest.fixture
def lab():
    return Lab()


def denied(result, code):
    assert isinstance(result, cl.Denial), result
    assert result.reason_code == code, result
    assert result.to_dict() == {"ok": False, "reasonCode": code}
    assert not result


# -- shared digest vectors ------------------------------------------------------


class TestDigestVectors:
    def test_the_fixture_pins_the_profile_and_prefix(self):
        assert VECTORS["profile"] == cl.PROFILE
        assert VECTORS["digestPrefix"] == cl.DIGEST_PREFIX == "civic-lab/0.1/action\n"
        assert NOW == 1800000060

    @pytest.mark.parametrize("entry", VECTORS["vectors"], ids=lambda e: e["name"])
    def test_canonical_text_reproduces(self, entry):
        assert canonicalize(entry["action"]) == entry["canonical"]

    @pytest.mark.parametrize("entry", VECTORS["vectors"], ids=lambda e: e["name"])
    def test_action_digest_reproduces(self, entry):
        assert cl.action_digest(entry["action"]) == entry["actionDigest"]

    @pytest.mark.parametrize("entry", VECTORS["vectors"], ids=lambda e: e["name"])
    def test_every_vector_action_parses(self, entry):
        assert cl.parse_action(entry["action"]) == entry["action"]

    def test_digest_is_unpadded_base64url_of_32_bytes(self):
        digest = cl.action_digest(BALLOT)
        assert "=" not in digest and len(digest) == 43
        assert len(b64u_decode(digest)) == 32


# -- strict parsing -------------------------------------------------------------


class TestParseAction:
    @pytest.mark.parametrize(
        "mutation",
        [
            {"extra": "x"},
            {"profile": "civic-lab/0.2"},
            {"choice": "maybe"},
            {"actorKind": "robot"},
            {"issuedAt": "1800000000"},
            {"issuedAt": 1800000000.0},
            {"issuedAt": True},
            {"expiresAt": 1800000000},  # lifetime 0
            {"expiresAt": 1800000121},  # lifetime 121
            {"request": ""},
            {"request": "réq"},
            {"subject": None},
        ],
    )
    def test_ballot_mutations_are_refused(self, mutation):
        with pytest.raises(ValidationError):
            cl.parse_action(ballot(**mutation))

    def test_a_missing_field_is_refused(self):
        action = ballot()
        del action["charter"]
        with pytest.raises(ValidationError):
            cl.parse_action(action)

    def test_an_unknown_action_is_refused(self):
        with pytest.raises(ValidationError):
            cl.parse_action(ballot(action="ballot.tally"))

    def test_a_read_never_carries_subject_or_choice(self):
        with pytest.raises(ValidationError):
            cl.parse_action(dict(READ, subject=SUBJECT))
        with pytest.raises(ValidationError):
            cl.parse_action(dict(READ, choice="yes"))

    def test_a_read_cannot_be_relabelled_as_a_write(self):
        with pytest.raises(ValidationError):
            cl.parse_action(dict(READ, action=cl.ACTION_BALLOT_CAST))

    def test_wire_text_with_duplicate_keys_is_refused(self):
        text = json.dumps(BALLOT)[:-1] + ',"choice":"no"}'
        with pytest.raises(ValidationError):
            cl.parse_action(text)

    def test_wire_text_parses_to_the_same_action(self):
        assert cl.parse_action(json.dumps(BALLOT)) == BALLOT


# -- the positive case ----------------------------------------------------------


class TestPositive:
    def test_the_whole_fixture_passes_at_now(self, lab):
        action = ballot()
        receipt = lab.receipt(action)
        controller = cl.verify_controller(action, receipt, lab.ctx)
        assert isinstance(controller, cl.VerifiedController)
        assert controller.subject == SUBJECT
        assert controller.action_digest == cl.action_digest(action)

        grant = cl.authorize(action, controller, STANDING, lab.ctx)
        assert isinstance(grant, cl.IssuedGrant)
        payload = grant.payload
        assert set(payload) == {
            "profile", "issuer", "grantId", "receiptId", "subject", "actorKind",
            "polity", "request", "actionDigest", "aud", "issuedAt", "expiresAt",
            "credentialEpoch", "admissionEpoch",
        }
        assert payload["issuer"] == KEYCHAIN
        assert payload["receiptId"] == "rcpt-1"
        assert payload["actorKind"] == "human"
        assert payload["issuedAt"] == NOW
        assert payload["credentialEpoch"] == CREDENTIAL_EPOCH
        assert payload["admissionEpoch"] == ADMISSION_EPOCH

        intent = cl.verify_grant(action, grant.jws, lab.current_status(), lab.ctx)
        assert isinstance(intent, cl.VerifiedIntent)
        assert intent.slot_key == "coop-a|meeting-day@2|slot-b"

        outcome = cl.consume(action, grant.jws, lab.current_status(), lab.ctx)
        assert isinstance(outcome, cl.Outcome)
        assert outcome.reason_code == cl.ACCEPTED
        assert outcome.to_dict()["actionDigest"] == cl.action_digest(action)
        assert lab.ledger.count_effects() == 1

    def test_the_grant_has_the_shortest_permitted_expiry(self, lab):
        # action expires 1800000120, now + ttl = 1800000120, receipt 1800000110
        assert lab.grant().expires_at == RECEIPT_EXPIRES_AT
        lab.ctx.grant_ttl_seconds = 10
        assert lab.grant().expires_at == NOW + 10
        action = ballot(expiresAt=NOW + 5)
        assert lab.grant(action, lab.receipt(action, expires_at=NOW + 5)).expires_at == NOW + 5

    def test_the_grant_is_a_typed_eddsa_jws_with_the_signer_kid(self, lab):
        grant = lab.grant()
        decoded = jws.decode_compact(grant.jws)
        assert decoded.header == {
            "alg": "EdDSA",
            "kid": keys.public_jwk(lab.keychain_key.public_key())["kid"],
            "typ": cl.TYP_GRANT,
        }
        assert decoded.payload == grant.payload

    def test_the_receipt_is_a_typed_jws_with_the_profile_fields(self, lab):
        decoded = jws.decode_compact(lab.receipt(), expected_typ=cl.TYP_CONTROLLER_RECEIPT)
        assert set(decoded.payload) == {
            "profile", "issuer", "receiptId", "subject", "polity", "request",
            "actionDigest", "aud", "verifiedAt", "expiresAt", "credentialEpoch",
            "userVerified",
        }
        assert decoded.payload["userVerified"] is True

    def test_standing_can_come_from_the_policy_reader(self, lab):
        action = ballot()
        controller = cl.verify_controller(action, lab.receipt(action), lab.ctx)
        assert isinstance(cl.authorize(action, controller, None, lab.ctx), cl.IssuedGrant)

    def test_an_agent_can_read_an_explanation_it_holds_a_mandate_for(self, lab):
        granted = cl.authorize_read(
            {"actorKind": "agent", "agent": "agent-x"}, lab.mandate(), "reasons@9", lab.ctx
        )
        assert isinstance(granted, cl.GrantedRead)
        assert granted.resource == "reasons@9"
        assert granted.principal == SUBJECT


# -- required examples, one failure at a time -----------------------------------


class TestRequiredExamples:
    def test_unknown_property_is_invalid_schema(self, lab):
        action = ballot(extra="x")
        denied(cl.verify_controller(action, lab.receipt(), lab.ctx), cl.INVALID_SCHEMA)
        denied(cl.verify_grant(action, lab.grant().jws, lab.current_status(), lab.ctx),
               cl.INVALID_SCHEMA)
        assert lab.ledger.count_effects() == 0

    def test_unknown_profile_is_invalid_schema(self, lab):
        denied(cl.verify_controller(ballot(profile="civic-lab/0.2"), lab.receipt(), lab.ctx),
               cl.INVALID_SCHEMA)

    def test_changing_the_choice_after_approval_is_binding_mismatch(self, lab):
        approved = ballot(choice="yes")
        receipt = lab.receipt(approved)
        changed = ballot(choice="no")  # same request, same everything else
        denied(cl.verify_controller(changed, receipt, lab.ctx), cl.BINDING_MISMATCH)
        grant = lab.grant(approved, receipt)
        denied(cl.verify_grant(changed, grant.jws, lab.current_status(), lab.ctx),
               cl.BINDING_MISMATCH)
        denied(cl.consume(changed, grant.jws, lab.current_status(), lab.ctx),
               cl.BINDING_MISMATCH)
        assert lab.ledger.count_effects() == 0

    def test_a_different_audience_is_wrong_scope(self, lab):
        action = ballot(aud="other-lab")
        denied(cl.verify_controller(action, lab.receipt(action), lab.ctx), cl.WRONG_SCOPE)
        # A receipt for another audience presented with the right action.
        denied(cl.verify_controller(ballot(), lab.receipt(action), lab.ctx), cl.WRONG_SCOPE)

    def test_a_different_polity_is_wrong_scope(self, lab):
        action = ballot(polity="coop-b")
        denied(cl.verify_controller(action, lab.receipt(action), lab.ctx), cl.WRONG_SCOPE)
        grant = lab.grant()
        lab.ctx.polities = frozenset({"coop-b"})
        denied(cl.verify_grant(ballot(), grant.jws, lab.current_status(), lab.ctx),
               cl.WRONG_SCOPE)

    def test_clock_equal_to_expiry_is_expired(self, lab):
        receipt = lab.receipt()
        grant = lab.grant()
        lab.clock._now = BALLOT["expiresAt"]
        lab.set_status()
        denied(cl.verify_controller(ballot(), receipt, lab.ctx), cl.EXPIRED)
        denied(cl.verify_grant(ballot(), grant.jws, lab.current_status(), lab.ctx), cl.EXPIRED)

    def test_clock_equal_to_receipt_expiry_is_expired(self, lab):
        receipt = lab.receipt()
        lab.clock._now = RECEIPT_EXPIRES_AT
        lab.set_status()
        denied(cl.verify_controller(ballot(), receipt, lab.ctx), cl.EXPIRED)

    def test_clock_equal_to_grant_expiry_is_expired(self, lab):
        grant = lab.grant()
        lab.clock._now = grant.expires_at
        lab.set_status()
        denied(cl.verify_grant(ballot(), grant.jws, lab.current_status(), lab.ctx), cl.EXPIRED)

    def test_a_recovered_account_is_revoked(self, lab):
        receipt = lab.receipt()  # credentialEpoch 3
        lab.set_status(credential_epoch=CREDENTIAL_EPOCH + 1)
        denied(cl.verify_controller(ballot(), receipt, lab.ctx), cl.REVOKED)

    def test_a_recovered_account_after_issuance_is_revoked_at_consumption(self, lab):
        grant = lab.grant()
        lab.set_status(credential_epoch=CREDENTIAL_EPOCH + 1)
        denied(cl.consume(ballot(), grant.jws, lab.current_status(), lab.ctx), cl.REVOKED)
        assert lab.ledger.count_effects() == 0

    def test_a_suspended_member_is_revoked(self, lab):
        action = ballot()
        controller = cl.verify_controller(action, lab.receipt(action), lab.ctx)
        denied(cl.authorize(action, controller, dict(STANDING, active=False), lab.ctx), cl.REVOKED)
        lab.set_status(suspended=True)
        denied(cl.authorize(action, controller, STANDING, lab.ctx), cl.REVOKED)

    def test_an_agent_credential_for_a_ballot_is_human_required(self, lab):
        mandate = lab.mandate()
        actor = {"actorKind": "agent", "agent": "agent-x"}
        assert isinstance(cl.authorize_read(actor, mandate, "reasons@9", lab.ctx), cl.GrantedRead)

        agent_ballot = ballot(actorKind="agent")
        denied(cl.verify_controller(agent_ballot, lab.receipt(agent_ballot), lab.ctx),
               cl.HUMAN_REQUIRED)
        # The mandate is not a grant, whatever the action says.
        denied(cl.verify_grant(ballot(), mandate, lab.current_status(), lab.ctx), cl.INVALID_SCHEMA)
        denied(cl.verify_grant(agent_ballot, mandate, lab.current_status(), lab.ctx),
               cl.HUMAN_REQUIRED)
        # Even a KeyChain-signed grant naming an agent actor is refused.
        forged = lab.forge_grant(dict(lab.grant().payload, actorKind="agent"))
        denied(cl.verify_grant(ballot(), forged, lab.current_status(), lab.ctx), cl.HUMAN_REQUIRED)
        assert lab.ledger.count_effects() == 0

    def test_a_status_outage_is_status_unknown_with_no_write(self, lab):
        receipt = lab.receipt()
        grant = lab.grant()
        lab.status.available = False
        denied(cl.verify_controller(ballot(), receipt, lab.ctx), cl.STATUS_UNKNOWN)
        denied(cl.verify_grant(ballot(), grant.jws, None, lab.ctx), cl.STATUS_UNKNOWN)
        denied(cl.consume(ballot(), grant.jws, None, lab.ctx), cl.STATUS_UNKNOWN)
        assert lab.ledger.count_effects() == 0
        assert lab.ledger.remaining_uses(grant.grant_id) == 1

    def test_the_same_accepted_request_returns_the_original_outcome(self, lab):
        grant = lab.grant()
        first = lab.cast(grant=grant)
        second = lab.cast(grant=grant)
        assert isinstance(first, cl.Outcome) and isinstance(second, cl.Outcome)
        assert second.to_dict() == first.to_dict()
        assert lab.ledger.count_effects() == 1

    def test_a_new_request_from_the_same_slot_is_already_cast(self, lab):
        assert isinstance(lab.cast(), cl.Outcome)
        again = ballot(request="req-009", choice="no")
        denied(lab.cast(again, lab.grant(again, lab.receipt(again, receipt_id="rcpt-2"))),
               cl.ALREADY_CAST)
        assert lab.ledger.count_effects() == 1

    def test_a_consumed_request_with_different_contents_is_a_conflict(self, lab):
        grant = lab.grant()
        assert isinstance(lab.cast(grant=grant), cl.Outcome)
        other = ballot(choice="no")
        denied(cl.consume(other, lab.grant(other, lab.receipt(other)).jws,
                          lab.current_status(), lab.ctx), cl.BINDING_MISMATCH)


# -- review gates ----------------------------------------------------------------


class TestReviewGates:
    def test_a_receipt_presented_as_a_grant_is_refused(self, lab):
        denied(cl.verify_grant(ballot(), lab.receipt(), lab.current_status(), lab.ctx),
               cl.INVALID_SCHEMA)

    def test_a_grant_presented_as_a_receipt_is_refused(self, lab):
        denied(cl.verify_controller(ballot(), lab.grant().jws, lab.ctx), cl.INVALID_SCHEMA)

    def test_an_unexpected_signing_key_is_refused(self, lab):
        stranger = keys.generate_private_key()
        receipt = cl.issue_controller_receipt(
            stranger, HUMANKEY, "rcpt-1", ballot(), RECEIPT_VERIFIED_AT, RECEIPT_EXPIRES_AT,
            CREDENTIAL_EPOCH,
        )
        denied(cl.verify_controller(ballot(), receipt, lab.ctx), cl.INVALID_SCHEMA)

    def test_a_key_trusted_for_one_record_type_cannot_sign_another(self, lab):
        # HumanKey's key is trusted for receipts and mandates, never for grants.
        forged = jws.sign_compact(lab.humankey_key, cl.TYP_GRANT,
                                  dict(lab.grant().payload, issuer=HUMANKEY))
        denied(cl.verify_grant(ballot(), forged, lab.current_status(), lab.ctx), cl.INVALID_SCHEMA)

    def test_a_retired_issuer_key_is_revoked_but_still_on_record(self, lab):
        receipt = lab.receipt()
        kid = jws.key_id_of(lab.humankey_key.public_key())
        lab.issuers.retire(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid)
        denied(cl.verify_controller(ballot(), receipt, lab.ctx), cl.REVOKED)
        # Historical evidence: the key is still there for an auditor.
        entry = lab.issuers.lookup(HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, kid)
        assert entry["retired"] is True
        decoded = jws.decode_compact(receipt)
        assert jws.verify_compact(decoded, entry["key"]) == decoded.payload

    def test_a_tampered_payload_fails_the_signature(self, lab):
        grant = lab.grant()
        head, _payload, sig = grant.jws.split(".")
        tampered = b64u_encode(canonicalize(dict(grant.payload, subject="member-c")).encode())
        denied(cl.verify_grant(ballot(subject="member-c"), "%s.%s.%s" % (head, tampered, sig),
                               lab.current_status(), lab.ctx), cl.INVALID_SCHEMA)

    def test_a_non_canonical_payload_is_refused_even_when_signed(self, lab):
        payload = lab.grant().payload
        header = {"alg": "EdDSA", "kid": jws.key_id_of(lab.keychain_key.public_key()),
                  "typ": cl.TYP_GRANT}
        loose = json.dumps(payload, indent=1)  # valid JSON, not JCS
        signing_input = "%s.%s" % (b64u_encode(canonicalize(header).encode()),
                                   b64u_encode(loose.encode()))
        token = "%s.%s" % (signing_input, keys.sign(lab.keychain_key, signing_input.encode()))
        denied(cl.verify_grant(ballot(), token, lab.current_status(), lab.ctx), cl.INVALID_SCHEMA)

    def test_an_unsigned_receipt_is_refused(self, lab):
        decoded = jws.decode_compact(lab.receipt())
        denied(cl.verify_controller(ballot(), decoded.payload, lab.ctx), cl.INVALID_SCHEMA)

    def test_a_receipt_without_user_verification_is_human_required(self, lab):
        denied(cl.verify_controller(ballot(), lab.receipt(user_verified=False), lab.ctx),
               cl.HUMAN_REQUIRED)

    def test_a_receipt_verified_outside_the_action_window_is_expired(self, lab):
        denied(cl.verify_controller(ballot(), lab.receipt(verified_at=BALLOT["issuedAt"] - 1),
                                    lab.ctx), cl.EXPIRED)

    def test_a_receipt_that_outlives_the_action_is_expired(self, lab):
        denied(cl.verify_controller(ballot(), lab.receipt(expires_at=BALLOT["expiresAt"] + 1),
                                    lab.ctx), cl.EXPIRED)

    def test_a_grant_that_outlives_the_action_is_expired(self, lab):
        forged = lab.forge_grant(dict(lab.grant().payload, expiresAt=BALLOT["expiresAt"] + 1))
        denied(cl.verify_grant(ballot(), forged, lab.current_status(), lab.ctx), cl.EXPIRED)

    def test_stale_status_evidence_is_status_unknown(self, lab):
        grant = lab.grant()
        lab.set_status(as_of=NOW - cl.DEFAULT_MAX_STATUS_AGE_SECONDS - 1)
        denied(cl.verify_grant(ballot(), grant.jws, lab.current_status(), lab.ctx),
               cl.STATUS_UNKNOWN)
        lab.set_status(as_of=NOW - cl.DEFAULT_MAX_STATUS_AGE_SECONDS)
        assert isinstance(cl.verify_grant(ballot(), grant.jws, lab.current_status(), lab.ctx),
                          cl.VerifiedIntent)

    def test_a_spent_grant_is_already_cast_on_verification(self, lab):
        grant = lab.grant()
        assert isinstance(lab.cast(grant=grant), cl.Outcome)
        denied(cl.verify_grant(ballot(), grant.jws, lab.current_status(), lab.ctx),
               cl.ALREADY_CAST)
        assert lab.ledger.remaining_uses(grant.grant_id) == 0

    def test_a_stale_admission_epoch_is_revoked(self, lab):
        grant = lab.grant()
        lab.set_status(admission_epoch=ADMISSION_EPOCH + 1)
        denied(cl.verify_grant(ballot(), grant.jws, lab.current_status(), lab.ctx), cl.REVOKED)

    def test_a_verified_controller_cannot_be_supplied_from_outside(self, lab):
        with pytest.raises(TypeError):
            cl.authorize(ballot(), {"subject": SUBJECT}, STANDING, lab.ctx)

    def test_standing_for_another_franchise_is_binding_mismatch(self, lab):
        action = ballot()
        controller = cl.verify_controller(action, lab.receipt(action), lab.ctx)
        denied(cl.authorize(action, controller, dict(STANDING, franchise="roster@5"), lab.ctx),
               cl.BINDING_MISMATCH)

    def test_an_altered_resource_is_wrong_scope(self, lab):
        actor = {"actorKind": "agent", "agent": "agent-x"}
        denied(cl.authorize_read(actor, lab.mandate(), "reasons@10", lab.ctx), cl.WRONG_SCOPE)
        denied(cl.authorize_read(actor, lab.mandate(), "reasons@9x", lab.ctx), cl.WRONG_SCOPE)

    def test_a_mandate_for_another_agent_is_binding_mismatch(self, lab):
        denied(cl.authorize_read({"actorKind": "agent", "agent": "agent-y"}, lab.mandate(),
                                 "reasons@9", lab.ctx), cl.BINDING_MISMATCH)

    def test_a_revoked_mandate_denies_the_very_next_read(self, lab):
        actor = {"actorKind": "agent", "agent": "agent-x"}
        mandate = lab.mandate()
        assert isinstance(cl.authorize_read(actor, mandate, "reasons@9", lab.ctx), cl.GrantedRead)
        lab.status.set_mandate("mandate-1", cl.MandateStatus(as_of=NOW, revoked=True))
        denied(cl.authorize_read(actor, mandate, "reasons@9", lab.ctx), cl.REVOKED)

    def test_an_unknown_mandate_status_denies_a_read(self, lab):
        actor = {"actorKind": "agent", "agent": "agent-x"}
        mandate = lab.mandate()
        lab.status.available = False
        denied(cl.authorize_read(actor, mandate, "reasons@9", lab.ctx), cl.STATUS_UNKNOWN)

    def test_a_mandate_cannot_be_issued_for_a_write_or_delegated(self, lab):
        with pytest.raises(ValidationError):
            cl._parse_mandate_payload(
                dict(jws.decode_compact(lab.mandate()).payload, action=cl.ACTION_BALLOT_CAST)
            )
        with pytest.raises(ValidationError):
            cl._parse_mandate_payload(dict(jws.decode_compact(lab.mandate()).payload, depth=1))

    def test_a_human_actor_cannot_use_a_read_mandate(self, lab):
        denied(cl.authorize_read({"actorKind": "human", "agent": "agent-x"}, lab.mandate(),
                                 "reasons@9", lab.ctx), cl.INVALID_SCHEMA)


# -- the in-memory ledger ---------------------------------------------------------


class TestMemoryLedger:
    def test_concurrent_spends_against_one_remaining_give_one_success(self):
        ledger = cl.MemoryLedger()
        ledger.register_mandate("m", max_uses=1)
        barrier = threading.Barrier(16)
        results = []

        def spend():
            barrier.wait()
            results.append(ledger.reserve_use("m"))

        threads = [threading.Thread(target=spend) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert results.count(True) == 1
        assert ledger.remaining_uses("m") == 0

    def test_release_returns_the_use_and_commit_spends_it(self):
        ledger = cl.MemoryLedger()
        assert ledger.reserve_use("m", max_uses=1)
        ledger.release_use("m")
        assert ledger.remaining_uses("m") == 1
        assert ledger.reserve_use("m")
        ledger.commit_use("m")
        assert ledger.remaining_uses("m") == 0
        assert not ledger.reserve_use("m")


# -- the compact JWS layer --------------------------------------------------------


class TestJws:
    def test_sign_and_verify_round_trip(self):
        key = keys.generate_private_key()
        token = jws.sign_compact(key, "x/T+jws", {"b": 1, "a": "z"})
        decoded = jws.decode_compact(token, expected_typ="x/T+jws")
        assert decoded.payload == {"a": "z", "b": 1}
        assert jws.verify_compact(decoded, key.public_key()) == decoded.payload

    def test_the_wrong_key_is_caught_by_kid_before_the_signature(self):
        key, other = keys.generate_private_key(), keys.generate_private_key()
        decoded = jws.decode_compact(jws.sign_compact(key, "t", {"a": 1}))
        with pytest.raises(SignatureError):
            jws.verify_compact(decoded, other.public_key())

    def test_extra_header_members_are_refused(self):
        key = keys.generate_private_key()
        header = {"alg": "EdDSA", "kid": jws.key_id_of(key.public_key()), "typ": "t",
                  "jku": "https://evil.example/keys"}
        signing_input = "%s.%s" % (b64u_encode(canonicalize(header).encode()),
                                   b64u_encode(canonicalize({"a": 1}).encode()))
        token = "%s.%s" % (signing_input, keys.sign(key, signing_input.encode()))
        with pytest.raises(ValidationError):
            jws.decode_compact(token)

    def test_a_float_payload_cannot_be_signed(self):
        with pytest.raises(ValidationError):
            jws.sign_compact(keys.generate_private_key(), "t", {"a": 1.5})


class TestIssuerDescriptors:
    """``{issuer, typ, kid, publicKeyJwk}``: the out-of-band record a party
    publishes so another can pin its key."""

    def descriptor(self, lab, **overrides):
        record = cl.issuer_descriptor(
            HUMANKEY, cl.TYP_CONTROLLER_RECEIPT, lab.humankey_key.public_key()
        ).to_dict()
        record.update(overrides)
        return record

    def test_a_descriptor_round_trips_and_pins_the_thumbprint(self, lab):
        record = self.descriptor(lab)
        assert set(record) == {"issuer", "typ", "kid", "publicKeyJwk"}
        assert set(record["publicKeyJwk"]) == {"kty", "crv", "x"}
        loaded = cl.load_issuer_descriptor(record)
        assert loaded.kid == record["kid"] == jws.key_id_of(lab.humankey_key.public_key())
        assert loaded.to_dict() == record
        assert cl.load_issuer_descriptor(json.dumps(record)).kid == record["kid"]

    def test_a_kid_that_is_not_the_thumbprint_is_refused(self, lab):
        other = jws.key_id_of(keys.generate_private_key().public_key())
        with pytest.raises(ValidationError, match="RFC 7638"):
            cl.load_issuer_descriptor(self.descriptor(lab, kid=other))

    @pytest.mark.parametrize(
        "mutation",
        [
            {"typ": "keychain/RevocationSnapshot+jws"},
            {"typ": "civic-lab/Grant"},
            {"issuer": ""},
            {"extra": 1},
            {"publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}},
            {"publicKeyJwk": {"kty": "OKP", "crv": "X25519", "x": "AAAA"}},
        ],
    )
    def test_malformed_descriptors_are_refused(self, lab, mutation):
        with pytest.raises(ValidationError):
            cl.load_issuer_descriptor(self.descriptor(lab, **mutation))

    def test_a_jwk_with_a_kid_member_is_refused(self, lab):
        """The descriptor carries kid at the top; the JWK is the bare key."""
        record = self.descriptor(lab)
        record["publicKeyJwk"]["kid"] = record["kid"]
        with pytest.raises(ValidationError, match="unknown field"):
            cl.load_issuer_descriptor(record)

    def test_a_missing_descriptor_field_is_refused(self, lab):
        record = self.descriptor(lab)
        del record["kid"]
        with pytest.raises(ValidationError, match="missing"):
            cl.load_issuer_descriptor(record)

    def test_a_registry_built_from_a_descriptor_verifies_the_receipt(self, lab):
        registry = cl.TrustedIssuerRegistry()
        kid = registry.add_descriptor(self.descriptor(lab))
        lab.ctx.issuers = registry
        verified = cl.verify_controller(ballot(), lab.receipt(), lab.ctx)
        assert isinstance(verified, cl.VerifiedController)
        assert kid == jws.key_id_of(lab.humankey_key.public_key())

    def test_a_descriptor_for_another_type_does_not_cover_receipts(self, lab):
        registry = cl.TrustedIssuerRegistry()
        registry.add_descriptor(self.descriptor(lab, typ=cl.TYP_READ_MANDATE))
        lab.ctx.issuers = registry
        denied(cl.verify_controller(ballot(), lab.receipt(), lab.ctx), cl.INVALID_SCHEMA)

    def test_issuer_descriptor_refuses_an_unknown_type(self, lab):
        with pytest.raises(ValidationError):
            cl.issuer_descriptor(HUMANKEY, "nope", lab.humankey_key.public_key())
