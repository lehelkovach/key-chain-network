"""The civic-lab/0.1 flow over HTTP (docs/CIVIC-LAB-ADAPTER.md, HTTP section).

Everything runs through Flask's test client against the SQLite store: the
issuer registry, the lab status store, the use ledger and the grant signer
are the production objects, and the clock is pinned through the lab flag so
the fixture at now=1800000060 reproduces exactly.
"""

import json
import logging
import os

import pytest

from conftest import TEST_API_TOKEN
from keychain import civic_adapters as ca
from keychain import civic_lab as cl
from keychain import keys
from keychain.config import KeyChainConfig
from keychain.errors import ConfigurationError
from keychain.jws import decode_compact, key_id_of
from keychain.service import KeyChainService
from server import create_app

from tests.test_civic_adapters import SUBJECT_DOCUMENT, FakeStatusService
from tests.test_civic_lab import (
    ADMISSION_EPOCH,
    AUDIENCE,
    CREDENTIAL_EPOCH,
    HUMANKEY,
    KEYCHAIN,
    NOW,
    POLITY,
    SLOT,
    STANDING,
    SUBJECT,
    Lab,
    ballot,
)

VECTOR_PATH = os.path.join(
    os.path.dirname(__file__), "vectors", "humankey_controller_receipt_example.json"
)
with open(VECTOR_PATH, "r", encoding="utf-8") as _handle:
    VECTOR = json.load(_handle)

STATUS = {
    "credentialEpoch": CREDENTIAL_EPOCH,
    "admissionEpoch": ADMISSION_EPOCH,
    "eligibilitySlot": SLOT,
}


def civic_config(**overrides):
    fields = {
        "db_path": ":memory:",
        "api_token": TEST_API_TOKEN,
        "auto_bootstrap_root": True,
        "default_root_name": "test-root",
        "civic_audience": AUDIENCE,
        "civic_polities": (POLITY,),
        "civic_issuer": KEYCHAIN,
        "lab_clock": True,
        "civic_clock_override": NOW,
    }
    fields.update(overrides)
    return KeyChainConfig(**fields)


@pytest.fixture
def civic_service(store, key_wrapper):
    return KeyChainService(store=store, key_wrapper=key_wrapper, config=civic_config())


@pytest.fixture
def client(civic_service):
    app = create_app(service=civic_service, config=civic_service.config)
    app.testing = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def lab(client, auth_headers):
    """A HumanKey signer whose receipt and mandate keys the server trusts, with
    the subject's status asserted through the operator route."""
    lab = Lab()
    for typ in (cl.TYP_CONTROLLER_RECEIPT, cl.TYP_READ_MANDATE):
        descriptor = cl.issuer_descriptor(HUMANKEY, typ, lab.humankey_key.public_key()).to_dict()
        assert client.post("/civic/issuers", json=descriptor, headers=auth_headers).status_code == 201
    response = client.put(
        "/civic/status/%s/%s" % (POLITY, SUBJECT), json=STATUS, headers=auth_headers
    )
    assert response.status_code == 200, response.json
    return lab


def authorize(client, auth_headers, lab, action=None, receipt=None, standing=None, **receipt_overrides):
    action = action or ballot()
    body = {
        "action": action,
        "controllerReceipt": receipt or lab.receipt(action, **receipt_overrides),
        "standing": STANDING if standing is None else standing,
    }
    return client.post("/civic/authorize", json=body, headers=auth_headers)


def consume(client, auth_headers, grant, action=None, outcome=None):
    body = {"action": action or ballot(), "grant": grant}
    if outcome is not None:
        body["outcome"] = outcome
    return client.post("/civic/consume", json=body, headers=auth_headers)


def denied(response, code, status):
    assert response.status_code == status, (response.status_code, response.json)
    assert response.json["reasonCode"] == code, response.json
    assert response.json["code"] == "civic_denied"
    assert isinstance(response.json["diagnostic"], str) and response.json["diagnostic"]
    assert set(response.json) == {"reasonCode", "diagnostic", "code", "error"}


class TestAuth:
    @pytest.mark.parametrize(
        "method,path",
        [
            ("POST", "/civic/authorize"),
            ("POST", "/civic/consume"),
            ("POST", "/civic/authorize-read"),
            ("GET", "/civic/issuers"),
            ("POST", "/civic/issuers"),
            ("DELETE", "/civic/issuers/x"),
            ("PUT", "/civic/status/coop-a/member-b"),
            ("GET", "/civic/status/coop-a/member-b"),
            ("PUT", "/civic/mandates/m/status"),
        ],
    )
    def test_every_civic_route_needs_the_operator_token(self, client, method, path):
        response = client.open(path, method=method, json={})
        assert response.status_code == 401
        assert response.json["code"] == "unauthorized"

    def test_the_issuer_document_is_open(self, client):
        assert client.get("/.well-known/civic-lab/issuer.json").status_code == 200


class TestIssuerDocument:
    def test_it_is_the_grant_descriptor_for_the_default_root(self, client, civic_service):
        document = client.get("/.well-known/civic-lab/issuer.json").json
        assert set(document) == {"issuer", "typ", "kid", "publicKeyJwk"}
        assert document["issuer"] == KEYCHAIN
        assert document["typ"] == cl.TYP_GRANT
        assert set(document["publicKeyJwk"]) == {"kty", "crv", "x"}
        root = civic_service.resolve_root()
        assert document["kid"] == root["key_id"]
        loaded = cl.load_issuer_descriptor(document)
        assert loaded.kid == document["kid"]
        jwks_kids = {key["kid"] for key in client.get("/.well-known/keychain/jwks.json").json["keys"]}
        assert document["kid"] in jwks_kids

    def test_grants_verify_offline_against_the_document(self, client, auth_headers, lab, civic_service):
        document = client.get("/.well-known/civic-lab/issuer.json").json
        grant = authorize(client, auth_headers, lab).json["grant"]
        # GovernChain's side: a registry holding only the published descriptor.
        registry = cl.TrustedIssuerRegistry()
        registry.add_descriptor(document)
        ctx = cl.Context(
            clock=cl.FixedClock(NOW), issuers=registry, status=None,
            audience=AUDIENCE, polities=[POLITY],
        )
        status = cl.SubjectStatus(CREDENTIAL_EPOCH, ADMISSION_EPOCH, SLOT, NOW)
        intent = cl.verify_grant(ballot(), grant, status, ctx)
        assert isinstance(intent, cl.VerifiedIntent), intent
        assert intent.subject == SUBJECT


class TestIssuers:
    def descriptor(self, typ=cl.TYP_CONTROLLER_RECEIPT):
        return cl.issuer_descriptor(HUMANKEY, typ, keys.generate_private_key().public_key()).to_dict()

    def test_add_list_and_retire(self, client, auth_headers):
        descriptor = self.descriptor()
        created = client.post("/civic/issuers", json=descriptor, headers=auth_headers)
        assert created.status_code == 201
        assert created.json["kid"] == descriptor["kid"]
        assert created.json["public_jwk"] == descriptor["publicKeyJwk"]
        assert created.json["retired"] is False
        again = client.post("/civic/issuers", json=descriptor, headers=auth_headers)
        assert again.status_code == 200
        listed = client.get("/civic/issuers", headers=auth_headers).json["issuers"]
        assert [row["kid"] for row in listed] == [descriptor["kid"]]

        retired = client.delete("/civic/issuers/%s" % descriptor["kid"], headers=auth_headers)
        assert retired.status_code == 200
        assert retired.json["kid"] == descriptor["kid"]
        assert [row["retired"] for row in retired.json["retired"]] == [True]
        listed = client.get("/civic/issuers", headers=auth_headers).json["issuers"]
        assert listed[0]["retired"] is True and listed[0]["retired_at"]

        back = client.post("/civic/issuers", json=descriptor, headers=auth_headers)
        assert back.status_code == 409
        assert back.json["conflict_code"] == "ISSUER_RETIRED"

    def test_retiring_an_unknown_kid_is_404(self, client, auth_headers):
        assert client.delete("/civic/issuers/nope", headers=auth_headers).status_code == 404

    def test_a_kid_that_is_not_the_thumbprint_is_refused(self, client, auth_headers):
        descriptor = self.descriptor()
        descriptor["kid"] = self.descriptor()["kid"]
        response = client.post("/civic/issuers", json=descriptor, headers=auth_headers)
        assert response.status_code == 400
        assert "RFC 7638" in response.json["error"]
        assert client.get("/civic/issuers", headers=auth_headers).json["issuers"] == []

    def test_a_grant_key_cannot_be_registered(self, client, auth_headers):
        response = client.post(
            "/civic/issuers", json=self.descriptor(cl.TYP_GRANT), headers=auth_headers
        )
        assert response.status_code == 400
        assert "grant" in response.json["error"]

    def test_a_malformed_descriptor_is_refused(self, client, auth_headers):
        response = client.post("/civic/issuers", json={"issuer": HUMANKEY}, headers=auth_headers)
        assert response.status_code == 400
        assert client.post("/civic/issuers", json=[1], headers=auth_headers).status_code == 400


class TestStatusRoutes:
    def test_put_and_get(self, client, auth_headers):
        response = client.put(
            "/civic/status/%s/%s" % (POLITY, SUBJECT), json=STATUS, headers=auth_headers
        )
        assert response.status_code == 200
        assert response.json == dict(
            STATUS, polity=POLITY, subject=SUBJECT, revoked=False, suspended=False, asOf=NOW
        )
        fetched = client.get("/civic/status/%s/%s" % (POLITY, SUBJECT), headers=auth_headers)
        assert fetched.json == response.json
        response = client.put(
            "/civic/status/%s/%s" % (POLITY, SUBJECT),
            json=dict(STATUS, suspended=True, asOf=NOW - 10), headers=auth_headers,
        )
        assert response.json["suspended"] is True and response.json["asOf"] == NOW - 10

    def test_an_unknown_subject_is_404(self, client, auth_headers):
        assert client.get("/civic/status/%s/nobody" % POLITY, headers=auth_headers).status_code == 404

    @pytest.mark.parametrize(
        "body",
        [
            {},
            {"credentialEpoch": 3, "admissionEpoch": 2},
            dict(STATUS, extra=1),
            dict(STATUS, credentialEpoch="3"),
            dict(STATUS, revoked="yes"),
            dict(STATUS, eligibilitySlot=""),
            dict(STATUS, asOf=-1),
        ],
    )
    def test_a_malformed_status_is_refused(self, client, auth_headers, body):
        response = client.put(
            "/civic/status/%s/%s" % (POLITY, SUBJECT), json=body, headers=auth_headers
        )
        assert response.status_code == 400
        assert client.get("/civic/status/%s/%s" % (POLITY, SUBJECT), headers=auth_headers).status_code == 404

    def test_mandate_status(self, client, auth_headers):
        response = client.put("/civic/mandates/mandate-1/status", json={}, headers=auth_headers)
        assert response.json == {"mandateId": "mandate-1", "revoked": False, "asOf": NOW}
        response = client.put(
            "/civic/mandates/mandate-1/status", json={"revoked": True}, headers=auth_headers
        )
        assert response.json["revoked"] is True
        assert client.put(
            "/civic/mandates/mandate-1/status", json={"revoked": 1}, headers=auth_headers
        ).status_code == 400


class TestAuthorize:
    def test_the_humankey_vector_receipt_yields_a_grant_over_http(self, client, auth_headers, civic_service):
        """The TypeScript-signed receipt, end to end through the network surface."""
        descriptor = VECTOR["issuerDescriptor"]
        assert client.post("/civic/issuers", json=descriptor, headers=auth_headers).status_code == 201
        action = VECTOR["action"]
        client.put(
            "/civic/status/%s/%s" % (action["polity"], action["subject"]),
            json={"credentialEpoch": VECTOR["receipt"]["credentialEpoch"],
                  "admissionEpoch": 1, "eligibilitySlot": "slot-b"},
            headers=auth_headers,
        )
        standing = {
            "polity": action["polity"], "subject": action["subject"],
            "franchise": action["franchise"], "active": True,
            "eligibilitySlot": "slot-b", "admissionEpoch": 1,
        }
        response = client.post(
            "/civic/authorize",
            json={"action": action, "controllerReceipt": VECTOR["jws"], "standing": standing},
            headers=auth_headers,
        )
        assert response.status_code == 200, response.json
        body = response.json
        assert set(body) == {"grant", "grantId", "expiresAt", "actionDigest", "receiptId"}
        assert body["actionDigest"] == VECTOR["actionDigest"]
        assert body["receiptId"] == VECTOR["receipt"]["receiptId"]
        decoded = decode_compact(body["grant"], expected_typ=cl.TYP_GRANT)
        assert decoded.kid == civic_service.resolve_root()["key_id"]
        assert decoded.payload["grantId"] == body["grantId"]
        assert decoded.payload["issuer"] == KEYCHAIN
        assert decoded.payload["expiresAt"] == body["expiresAt"] == min(
            action["expiresAt"], VECTOR["receipt"]["expiresAt"], NOW + 60
        )
        assert decoded.payload["credentialEpoch"] == VECTOR["receipt"]["credentialEpoch"]
        assert decoded.payload["admissionEpoch"] == 1
        # KC-3: the grant id is in the ledger with a budget of one.
        assert civic_service.store.remaining_uses(body["grantId"]) == 1

    def test_a_grant_is_issued_and_registered(self, client, auth_headers, lab, civic_service):
        response = authorize(client, auth_headers, lab)
        assert response.status_code == 200, response.json
        assert civic_service.store.remaining_uses(response.json["grantId"]) == 1
        audit = client.get("/audit", headers=auth_headers).json["audit"]
        issued = [row for row in audit if row["event"] == "civic.authorize"]
        assert issued and issued[0]["outcome"] == "issued"
        assert set(issued[0]["detail"]) == {"request", "grantId"}

    @pytest.mark.parametrize(
        "body",
        [
            {},
            {"action": ballot(), "controllerReceipt": "x.y.z"},
            {"action": ballot(), "controllerReceipt": 1, "standing": STANDING},
            {"action": "not an object", "controllerReceipt": "x.y.z", "standing": STANDING},
            {"action": ballot(), "controllerReceipt": "x.y.z", "standing": STANDING, "extra": 1},
        ],
    )
    def test_a_bad_envelope_is_invalid_schema(self, client, auth_headers, body):
        denied(client.post("/civic/authorize", json=body, headers=auth_headers), cl.INVALID_SCHEMA, 400)

    def test_a_non_json_body_is_invalid_request(self, client, auth_headers):
        response = client.post("/civic/authorize", data="nope", headers=auth_headers)
        assert response.status_code == 400

    def test_an_unknown_action_field_is_invalid_schema(self, client, auth_headers, lab):
        denied(authorize(client, auth_headers, lab, action=ballot(extra=1), receipt=lab.receipt()),
               cl.INVALID_SCHEMA, 400)

    def test_an_unsigned_receipt_is_invalid_schema(self, client, auth_headers, lab):
        denied(authorize(client, auth_headers, lab, receipt="a.b.c"), cl.INVALID_SCHEMA, 400)

    def test_an_untrusted_signer_is_invalid_schema(self, client, auth_headers, lab):
        stranger = Lab()
        denied(authorize(client, auth_headers, lab, receipt=stranger.receipt()), cl.INVALID_SCHEMA, 400)

    def test_a_different_audience_is_wrong_scope(self, client, auth_headers, lab):
        action = ballot(aud="other-lab")
        denied(authorize(client, auth_headers, lab, action=action), cl.WRONG_SCOPE, 403)

    def test_a_polity_not_served_here_is_wrong_scope(self, client, auth_headers, lab):
        action = ballot(polity="coop-z")
        denied(authorize(client, auth_headers, lab, action=action), cl.WRONG_SCOPE, 403)

    def test_a_changed_choice_is_binding_mismatch(self, client, auth_headers, lab):
        receipt = lab.receipt(ballot(choice="yes"))
        denied(authorize(client, auth_headers, lab, action=ballot(choice="no"), receipt=receipt),
               cl.BINDING_MISMATCH, 403)

    def test_an_expired_action_is_expired(self, client, auth_headers, lab):
        action = ballot(issuedAt=NOW - 100, expiresAt=NOW)
        denied(authorize(client, auth_headers, lab, action=action, verified_at=NOW - 50,
                         expires_at=NOW), cl.EXPIRED, 403)

    def test_a_retired_issuer_is_revoked(self, client, auth_headers, lab):
        kid = key_id_of(lab.humankey_key.public_key())
        assert client.delete("/civic/issuers/%s" % kid, headers=auth_headers).status_code == 200
        denied(authorize(client, auth_headers, lab), cl.REVOKED, 403)

    def test_a_recovered_account_is_revoked(self, client, auth_headers, lab):
        client.put("/civic/status/%s/%s" % (POLITY, SUBJECT),
                   json=dict(STATUS, credentialEpoch=CREDENTIAL_EPOCH + 1), headers=auth_headers)
        denied(authorize(client, auth_headers, lab), cl.REVOKED, 403)

    def test_a_suspended_member_is_revoked(self, client, auth_headers, lab):
        client.put("/civic/status/%s/%s" % (POLITY, SUBJECT),
                   json=dict(STATUS, suspended=True), headers=auth_headers)
        denied(authorize(client, auth_headers, lab), cl.REVOKED, 403)

    def test_inactive_standing_is_revoked(self, client, auth_headers, lab):
        denied(authorize(client, auth_headers, lab, standing=dict(STANDING, active=False)),
               cl.REVOKED, 403)

    def test_standing_for_another_franchise_is_binding_mismatch(self, client, auth_headers, lab):
        denied(authorize(client, auth_headers, lab, standing=dict(STANDING, franchise="roster@5")),
               cl.BINDING_MISMATCH, 403)

    def test_malformed_standing_is_invalid_schema(self, client, auth_headers, lab):
        denied(authorize(client, auth_headers, lab, standing=dict(STANDING, extra=1)),
               cl.INVALID_SCHEMA, 400)

    def test_an_agent_actor_is_human_required(self, client, auth_headers, lab):
        action = ballot(actorKind="agent")
        denied(authorize(client, auth_headers, lab, action=action), cl.HUMAN_REQUIRED, 403)

    def test_a_receipt_without_user_verification_is_human_required(self, client, auth_headers, lab):
        denied(authorize(client, auth_headers, lab, user_verified=False), cl.HUMAN_REQUIRED, 403)

    def test_stale_status_is_503_status_unknown(self, client, auth_headers, lab, civic_service):
        client.put("/civic/status/%s/%s" % (POLITY, SUBJECT),
                   json=dict(STATUS, asOf=NOW - 61), headers=auth_headers)
        denied(authorize(client, auth_headers, lab), cl.STATUS_UNKNOWN, 503)
        # The bound is inclusive: exactly 60 s old is still evidence.
        client.put("/civic/status/%s/%s" % (POLITY, SUBJECT),
                   json=dict(STATUS, asOf=NOW - 60), headers=auth_headers)
        assert authorize(client, auth_headers, lab).status_code == 200

    def test_an_unknown_subject_is_503_status_unknown(self, client, auth_headers, lab):
        action = ballot(subject="member-z")
        denied(authorize(client, auth_headers, lab, action=action,
                         standing=dict(STANDING, subject="member-z")), cl.STATUS_UNKNOWN, 503)

    def test_denials_write_nothing(self, client, auth_headers, lab, civic_service):
        before = civic_service.store._query_one("SELECT COUNT(*) AS n FROM mandate_uses")["n"]
        denied(authorize(client, auth_headers, lab, action=ballot(aud="other-lab")), cl.WRONG_SCOPE, 403)
        after = civic_service.store._query_one("SELECT COUNT(*) AS n FROM mandate_uses")["n"]
        assert before == after
        audit = client.get("/audit", headers=auth_headers).json["audit"]
        denial = [row for row in audit if row["event"] == "civic.authorize"][0]
        assert denial["outcome"] == "denied"
        assert denial["detail"] == {"request": "req-007", "reasonCode": cl.WRONG_SCOPE}


class TestConsume:
    def grant(self, client, auth_headers, lab, action=None, **overrides):
        response = authorize(client, auth_headers, lab, action=action, **overrides)
        assert response.status_code == 200, response.json
        return response.json

    def test_a_grant_is_consumed_once_and_replays_return_the_original(self, client, auth_headers, lab, civic_service):
        grant = self.grant(client, auth_headers, lab)
        first = consume(client, auth_headers, grant["grant"])
        assert first.status_code == 200, first.json
        outcome = first.json
        assert set(outcome) == {"request", "effectId", "actionDigest", "acceptedAt", "reasonCode"}
        assert outcome["reasonCode"] == cl.ACCEPTED
        assert outcome["request"] == "req-007"
        assert outcome["actionDigest"] == grant["actionDigest"]
        assert outcome["acceptedAt"] == NOW
        assert civic_service.store.count_effects() == 1
        assert civic_service.store.remaining_uses(grant["grantId"]) == 0

        second = consume(client, auth_headers, grant["grant"])
        assert second.status_code == 200 and second.json == outcome
        third = consume(client, auth_headers, grant["grant"], outcome=outcome)
        assert third.status_code == 200 and third.json == outcome
        assert civic_service.store.count_effects() == 1

    def test_a_replay_claiming_a_different_outcome_is_409_already_cast(self, client, auth_headers, lab, civic_service):
        grant = self.grant(client, auth_headers, lab)
        outcome = consume(client, auth_headers, grant["grant"]).json
        forged = dict(outcome, effectId="someone-else")
        denied(consume(client, auth_headers, grant["grant"], outcome=forged), cl.ALREADY_CAST, 409)
        assert civic_service.store.count_effects() == 1

    def test_a_claimed_outcome_for_an_unrecorded_request_is_invalid_schema(self, client, auth_headers, lab, civic_service):
        grant = self.grant(client, auth_headers, lab)
        claim = {"request": "req-007", "effectId": "x", "actionDigest": grant["actionDigest"],
                 "acceptedAt": NOW, "reasonCode": cl.ACCEPTED}
        denied(consume(client, auth_headers, grant["grant"], outcome=claim), cl.INVALID_SCHEMA, 400)
        assert civic_service.store.count_effects() == 0
        assert civic_service.store.remaining_uses(grant["grantId"]) == 1

    def test_a_new_request_from_the_same_slot_is_409_already_cast(self, client, auth_headers, lab, civic_service):
        grant = self.grant(client, auth_headers, lab)
        assert consume(client, auth_headers, grant["grant"]).status_code == 200
        again = ballot(request="req-009")
        second = self.grant(client, auth_headers, lab, action=again, receipt_id="rcpt-2")
        denied(consume(client, auth_headers, second["grant"], action=again), cl.ALREADY_CAST, 409)
        assert civic_service.store.count_effects() == 1

    def test_a_second_grant_for_a_consumed_request_is_a_conflict(self, client, auth_headers, lab, civic_service):
        grant = self.grant(client, auth_headers, lab)
        assert consume(client, auth_headers, grant["grant"]).status_code == 200
        second = self.grant(client, auth_headers, lab, receipt_id="rcpt-2")
        denied(consume(client, auth_headers, second["grant"]), cl.BINDING_MISMATCH, 403)
        assert civic_service.store.count_effects() == 1

    def test_the_grant_is_bound_to_the_action(self, client, auth_headers, lab):
        grant = self.grant(client, auth_headers, lab)
        denied(consume(client, auth_headers, grant["grant"], action=ballot(choice="no")),
               cl.BINDING_MISMATCH, 403)

    def test_a_receipt_presented_as_a_grant_is_invalid_schema(self, client, auth_headers, lab):
        denied(consume(client, auth_headers, lab.receipt()), cl.INVALID_SCHEMA, 400)

    def test_a_grant_from_another_signer_is_invalid_schema(self, client, auth_headers, lab):
        other = Lab()
        grant = other.grant()
        denied(consume(client, auth_headers, grant.jws), cl.INVALID_SCHEMA, 400)

    def test_a_recovered_account_after_issuance_is_revoked_at_consumption(self, client, auth_headers, lab, civic_service):
        grant = self.grant(client, auth_headers, lab)
        client.put("/civic/status/%s/%s" % (POLITY, SUBJECT),
                   json=dict(STATUS, credentialEpoch=CREDENTIAL_EPOCH + 1), headers=auth_headers)
        denied(consume(client, auth_headers, grant["grant"]), cl.REVOKED, 403)
        assert civic_service.store.count_effects() == 0

    def test_a_status_outage_at_consumption_is_503_with_no_write(self, client, auth_headers, lab, civic_service):
        grant = self.grant(client, auth_headers, lab)
        client.put("/civic/status/%s/%s" % (POLITY, SUBJECT),
                   json=dict(STATUS, asOf=NOW - 120), headers=auth_headers)
        denied(consume(client, auth_headers, grant["grant"]), cl.STATUS_UNKNOWN, 503)
        assert civic_service.store.count_effects() == 0
        assert civic_service.store.remaining_uses(grant["grantId"]) == 1

    @pytest.mark.parametrize(
        "body",
        [
            {"grant": "a.b.c"},
            {"action": ballot(), "grant": 5},
            {"action": ballot(), "grant": "a.b.c", "outcome": "x"},
            {"action": ballot(), "grant": "a.b.c", "nope": 1},
        ],
    )
    def test_a_bad_envelope_is_invalid_schema(self, client, auth_headers, body):
        denied(client.post("/civic/consume", json=body, headers=auth_headers), cl.INVALID_SCHEMA, 400)

    def test_a_read_action_cannot_be_consumed(self, client, auth_headers, lab):
        from tests.test_civic_lab import READ
        denied(consume(client, auth_headers, "a.b.c", action=READ), cl.INVALID_SCHEMA, 400)


class TestAuthorizeRead:
    ACTOR = {"actorKind": "agent", "agent": "agent-x"}

    def read(self, client, auth_headers, mandate, resource="reasons@9", actor=None):
        return client.post(
            "/civic/authorize-read",
            json={"actor": actor or self.ACTOR, "mandate": mandate, "resource": resource},
            headers=auth_headers,
        )

    def test_a_mandate_grants_exactly_its_resources(self, client, auth_headers, lab):
        mandate = lab.mandate()
        client.put("/civic/mandates/mandate-1/status", json={}, headers=auth_headers)
        response = self.read(client, auth_headers, mandate)
        assert response.status_code == 200, response.json
        assert response.json == {
            "granted": True, "agent": "agent-x", "principal": SUBJECT, "polity": POLITY,
            "resource": "reasons@9", "mandateId": "mandate-1", "expiresAt": 1800003600,
        }
        denied(self.read(client, auth_headers, mandate, resource="reasons@10"), cl.WRONG_SCOPE, 403)
        denied(self.read(client, auth_headers, mandate, actor={"actorKind": "agent", "agent": "agent-y"}),
               cl.BINDING_MISMATCH, 403)

    def test_a_revoked_mandate_denies_the_very_next_read(self, client, auth_headers, lab):
        mandate = lab.mandate()
        client.put("/civic/mandates/mandate-1/status", json={}, headers=auth_headers)
        assert self.read(client, auth_headers, mandate).status_code == 200
        client.put("/civic/mandates/mandate-1/status", json={"revoked": True}, headers=auth_headers)
        denied(self.read(client, auth_headers, mandate), cl.REVOKED, 403)

    def test_an_unknown_mandate_status_is_503(self, client, auth_headers, lab):
        denied(self.read(client, auth_headers, lab.mandate()), cl.STATUS_UNKNOWN, 503)

    def test_a_human_actor_or_a_receipt_is_refused(self, client, auth_headers, lab):
        client.put("/civic/mandates/mandate-1/status", json={}, headers=auth_headers)
        denied(self.read(client, auth_headers, lab.mandate(), actor={"actorKind": "human", "agent": "x"}),
               cl.INVALID_SCHEMA, 400)
        denied(self.read(client, auth_headers, lab.receipt()), cl.INVALID_SCHEMA, 400)

    def test_a_bad_envelope_is_invalid_schema(self, client, auth_headers):
        denied(client.post("/civic/authorize-read", json={"mandate": "a.b.c"}, headers=auth_headers),
               cl.INVALID_SCHEMA, 400)


class TestRemoteStatus:
    """The HTTP status reader plugged into the service, against a fake."""

    def install(self, civic_service, fake):
        civic_service.civic_status_reader = ca.HttpStatusReader(
            "https://humankey.example/status", fetch=fake
        )
        return fake

    def test_a_fresh_remote_status_authorizes(self, client, auth_headers, lab, civic_service):
        fake = self.install(civic_service, FakeStatusService(body=SUBJECT_DOCUMENT))
        response = authorize(client, auth_headers, lab)
        assert response.status_code == 200, response.json
        assert fake.urls[0][0] == "https://humankey.example/status/subjects/coop-a/member-b"

    def test_an_unreachable_service_is_503_status_unknown(self, client, auth_headers, lab, civic_service):
        self.install(civic_service, FakeStatusService(error=OSError("refused")))
        denied(authorize(client, auth_headers, lab), cl.STATUS_UNKNOWN, 503)

    def test_a_malformed_remote_document_is_503_status_unknown(self, client, auth_headers, lab, civic_service):
        self.install(civic_service, FakeStatusService(body=dict(SUBJECT_DOCUMENT, extra=True)))
        denied(authorize(client, auth_headers, lab), cl.STATUS_UNKNOWN, 503)

    def test_the_lab_status_routes_are_disabled_when_status_is_remote(self, client, auth_headers, civic_service):
        self.install(civic_service, FakeStatusService(status=404))
        response = client.put("/civic/status/%s/%s" % (POLITY, SUBJECT), json=STATUS, headers=auth_headers)
        assert response.status_code == 409
        assert response.json["conflict_code"] == "STATUS_SOURCE_REMOTE"
        response = client.put("/civic/mandates/m/status", json={}, headers=auth_headers)
        assert response.status_code == 409

    def test_the_url_selects_the_reader_from_configuration(self, store, key_wrapper):
        service = KeyChainService(
            store=store, key_wrapper=key_wrapper,
            config=civic_config(humankey_status_url="https://humankey.example/status/"),
        )
        assert isinstance(service.civic_status_reader, ca.HttpStatusReader)
        assert service.civic_status_reader.base_url == "https://humankey.example/status"
        assert service.config.to_dict()["civic_status_source"] == "http"


class TestConfiguration:
    def test_a_clock_override_without_the_lab_flag_refuses_to_start(self):
        with pytest.raises(ConfigurationError) as info:
            civic_config(lab_clock=False)
        assert "KEYCHAIN_LAB_CLOCK" in str(info.value)
        with pytest.raises(ConfigurationError):
            KeyChainConfig.from_env({"KEYCHAIN_CIVIC_CLOCK_OVERRIDE": "1800000060"})

    def test_a_bad_clock_override_is_refused(self):
        with pytest.raises(ConfigurationError):
            civic_config(civic_clock_override=-1)
        with pytest.raises(ConfigurationError):
            KeyChainConfig.from_env({"KEYCHAIN_LAB_CLOCK": "1", "KEYCHAIN_CIVIC_CLOCK_OVERRIDE": "soon"})

    def test_without_the_lab_flag_the_civic_clock_is_real_time(self, store, key_wrapper):
        service = KeyChainService(
            store=store, key_wrapper=key_wrapper,
            config=civic_config(lab_clock=False, civic_clock_override=None),
        )
        assert isinstance(service.civic_clock(), cl.SystemClock)

    def test_from_env_reads_every_civic_variable(self):
        config = KeyChainConfig.from_env({
            "KEYCHAIN_CIVIC_AUDIENCE": " governchain-lab ",
            "KEYCHAIN_CIVIC_POLITIES": "coop-a, coop-b,",
            "KEYCHAIN_CIVIC_ISSUER": "keychain-lab",
            "KEYCHAIN_CIVIC_ISSUERS": "/etc/keychain/issuers.json",
            "KEYCHAIN_HUMANKEY_STATUS_URL": "https://humankey.example/status",
            "KEYCHAIN_CIVIC_GRANT_TTL_SECONDS": "30",
            "KEYCHAIN_CIVIC_MAX_STATUS_AGE_SECONDS": "15",
            "KEYCHAIN_LAB_CLOCK": "1",
            "KEYCHAIN_CIVIC_CLOCK_OVERRIDE": "1800000060",
        })
        assert config.civic_audience == "governchain-lab"
        assert config.civic_polities == ("coop-a", "coop-b")
        assert config.civic_issuer == "keychain-lab"
        assert config.civic_issuers_path == "/etc/keychain/issuers.json"
        assert config.humankey_status_url == "https://humankey.example/status"
        assert config.civic_grant_ttl_seconds == 30
        assert config.civic_max_status_age_seconds == 15
        assert config.lab_clock is True and config.civic_clock_override == 1800000060
        view = config.to_dict()
        assert view["civic_audience"] == "governchain-lab"
        assert view["civic_clock_override"] == 1800000060
        assert view["civic_status_source"] == "http"

    def test_defaults_leave_the_adapter_unconfigured(self):
        config = KeyChainConfig.from_env({})
        assert config.civic_audience is None and config.civic_polities == ()
        assert config.lab_clock is False and config.civic_clock_override is None

    def test_an_unconfigured_audience_is_a_configuration_error(self, store, key_wrapper, auth_headers):
        service = KeyChainService(
            store=store, key_wrapper=key_wrapper,
            config=civic_config(civic_audience=None),
        )
        app = create_app(service=service, config=service.config)
        app.testing = True
        with app.test_client() as test_client:
            response = test_client.post(
                "/civic/authorize",
                json={"action": ballot(), "controllerReceipt": "a.b.c", "standing": STANDING},
                headers=auth_headers,
            )
            assert response.status_code == 500
            assert response.json["code"] == "misconfigured"
            assert "KEYCHAIN_CIVIC_AUDIENCE" in response.json["error"]
            # The issuer document does not need the audience.
            assert test_client.get("/.well-known/civic-lab/issuer.json").status_code == 200

    def test_the_lab_clock_is_announced_at_startup(self, civic_service, caplog):
        with caplog.at_level(logging.WARNING, logger="keychain.server"):
            create_app(service=civic_service, config=civic_service.config)
        assert any("LAB CLOCK PINNED" in record.message for record in caplog.records)

    def test_metrics_show_the_civic_configuration(self, client, auth_headers):
        view = client.get("/metrics", headers=auth_headers).json["config"]
        assert view["civic_audience"] == AUDIENCE
        assert view["civic_polities"] == [POLITY]
        assert view["lab_clock"] is True
        assert view["civic_clock_override"] == NOW


class TestIssuersFile:
    def write(self, tmp_path, document):
        path = tmp_path / "issuers.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return str(path)

    def test_descriptors_are_trusted_at_startup(self, tmp_path, store, key_wrapper, auth_headers):
        path = self.write(tmp_path, [VECTOR["issuerDescriptor"]])
        service = KeyChainService(
            store=store, key_wrapper=key_wrapper, config=civic_config(civic_issuers_path=path),
        )
        app = create_app(service=service, config=service.config)
        app.testing = True
        with app.test_client() as test_client:
            listed = test_client.get("/civic/issuers", headers=auth_headers).json["issuers"]
        assert [row["kid"] for row in listed] == [VECTOR["kid"]]
        # The wrapped form and a restart are both fine.
        path = self.write(tmp_path, {"issuers": [VECTOR["issuerDescriptor"]]})
        service.config.civic_issuers_path = path
        create_app(service=service, config=service.config)
        assert len(store.list_civic_issuers()) == 1

    @pytest.mark.parametrize(
        "document",
        [
            {"not": "a list"},
            [{"issuer": HUMANKEY}],
            [dict(VECTOR["issuerDescriptor"], kid="wrong")],
            [dict(VECTOR["issuerDescriptor"], typ=cl.TYP_GRANT)],
        ],
    )
    def test_a_bad_file_refuses_to_start(self, tmp_path, store, key_wrapper, document):
        path = self.write(tmp_path, document)
        service = KeyChainService(
            store=store, key_wrapper=key_wrapper, config=civic_config(civic_issuers_path=path),
        )
        with pytest.raises(ConfigurationError) as info:
            create_app(service=service, config=service.config)
        assert "KEYCHAIN_CIVIC_ISSUERS" in str(info.value)
        assert store.list_civic_issuers() == []

    def test_a_missing_or_unreadable_file_refuses_to_start(self, tmp_path, store, key_wrapper):
        service = KeyChainService(
            store=store, key_wrapper=key_wrapper,
            config=civic_config(civic_issuers_path=str(tmp_path / "missing.json")),
        )
        with pytest.raises(ConfigurationError):
            create_app(service=service, config=service.config)
        broken = tmp_path / "broken.json"
        broken.write_text("{", encoding="utf-8")
        service.config.civic_issuers_path = str(broken)
        with pytest.raises(ConfigurationError):
            create_app(service=service, config=service.config)

    def test_a_retired_key_in_the_file_stays_retired(self, tmp_path, store, key_wrapper, auth_headers, caplog):
        path = self.write(tmp_path, [VECTOR["issuerDescriptor"]])
        service = KeyChainService(
            store=store, key_wrapper=key_wrapper, config=civic_config(civic_issuers_path=path),
        )
        app = create_app(service=service, config=service.config)
        app.testing = True
        with app.test_client() as test_client:
            assert test_client.delete("/civic/issuers/%s" % VECTOR["kid"], headers=auth_headers).status_code == 200
        with caplog.at_level(logging.WARNING, logger="keychain"):
            create_app(service=service, config=service.config)
        assert any("skipped" in record.message for record in caplog.records)
        assert store.list_civic_issuers()[0]["retired"] is True
