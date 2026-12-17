"""Regression tests for findings F1 and F2 in
docs/reviews/2026-12-17-patronus-review.md.

F1: a certificate's declared ``subject.key_id`` must be the thumbprint of its
``subject.public_key``; trust is decided on the key, not on the label.
F2: revoking a root removes it from trust, from JWKS and from minting.
"""

import uuid

import pytest

from keychain import certificates, keys, tokens
from keychain.errors import RevokedError
from keychain.canonical import to_iso8601, utcnow
from keychain.protocol import PROTOCOL_VERSION


def _sign(certificate, private_key):
    certificate["signature"] = {
        "alg": keys.JWS_ALGORITHM,
        "key_id": keys.public_jwk(private_key.public_key())["kid"],
        "value": keys.sign(private_key, certificates.signing_payload(certificate)),
    }
    return certificate


def _forged_chain(trusted_root_key_id):
    """A root whose subject claims a trusted key_id but carries another key.

    Nobody here holds the trusted root's private key: everything is signed by a
    key the attacker generated.
    """
    attacker = keys.generate_private_key()
    attacker_jwk = keys.public_jwk(attacker.public_key())
    root_subject = certificates.build_root_subject("forged", "forged", attacker_jwk)
    root_subject["key_id"] = trusted_root_key_id  # the lie
    root = _sign(
        {
            "kc_version": PROTOCOL_VERSION,
            "cert_type": certificates.CERT_TYPE_ROOT,
            "cert_id": str(uuid.uuid4()),
            "subject": root_subject,
            "issuer": {
                "cert_id": None,
                "key_id": attacker_jwk["kid"],
                "subject_ref": "root:forged",
                "self_signed": True,
            },
            "capabilities": ["*"],
            "issued_at": to_iso8601(utcnow()),
            "expires_at": None,
        },
        attacker,
    )
    leaf_key = keys.generate_private_key()
    leaf_subject = certificates.build_agent_subject(
        str(uuid.uuid4()),
        "agent:cursor.iac-bus.0",
        "orchestrator",
        keys.public_jwk(leaf_key.public_key()),
    )
    leaf = _sign(
        {
            "kc_version": PROTOCOL_VERSION,
            "cert_type": certificates.CERT_TYPE_AGENT,
            "cert_id": str(uuid.uuid4()),
            "subject": leaf_subject,
            "issuer": {
                "cert_id": root["cert_id"],
                "key_id": trusted_root_key_id,
                "subject_ref": "root:forged",
                "self_signed": False,
            },
            "capabilities": ["*"],
            "issued_at": to_iso8601(utcnow()),
            "expires_at": None,
        },
        attacker,
    )
    return [leaf, root], leaf_key, leaf_subject


def test_a_root_that_lies_about_its_key_id_is_rejected(root):
    chain, _leaf_key, _subject = _forged_chain(root["key_id"])
    assert not certificates.verify_chain(chain, [root["key_id"]]).valid


def test_the_service_rejects_a_token_on_a_forged_chain(service, root):
    chain, leaf_key, subject = _forged_chain(root["key_id"])
    token = tokens.issue_token(
        leaf_key, subject, ["*"], audience="iac-bus", chain=chain
    )
    result = service.verify_token(
        token, audience="iac-bus", required_capabilities=["agent.mint"]
    )
    assert not result.valid


def test_an_authority_signed_token_fails_after_its_root_is_revoked(service, root):
    minted = service.mint_agent(
        {"brand": "cursor", "repo_locale": "iac-bus", "role": "worker"}
    )
    token = service.issue_token(
        minted.agent["agent_uuid"], self_contained=False
    )["token"]
    service.revoke_root(root["key_id"])
    assert not service.verify_token(token).valid


def test_minting_under_a_revoked_root_is_refused(service, root):
    service.revoke_root(root["key_id"])
    with pytest.raises(RevokedError):
        service.mint_agent(
            {"brand": "cursor", "repo_locale": "other", "role": "worker"}
        )


# -- F1, further cases -------------------------------------------------------


def test_a_forged_wildcard_token_fails_offline_verification(root):
    chain, leaf_key, subject = _forged_chain(root["key_id"])
    token = tokens.issue_token(leaf_key, subject, ["*"], audience="iac-bus", chain=chain)
    result = tokens.verify_token(
        token, trusted_root_key_ids=[root["key_id"]], audience="iac-bus"
    )
    assert not result.valid
    assert any("key_id does not match" in error for error in result.errors)


def test_the_reported_root_key_id_is_derived_from_the_key(root):
    chain, _leaf_key, _subject = _forged_chain(root["key_id"])
    result = certificates.verify_chain(chain, [root["key_id"]])
    assert result.root_key_id != root["key_id"]


def test_an_agent_certificate_that_lies_about_its_key_id_fails(service):
    minted = service.mint_agent(
        {"brand": "cursor", "repo_locale": "iac-bus", "role": "worker"}
    )
    other = keys.public_jwk(keys.generate_private_key().public_key())
    leaf = dict(minted.chain[0])
    leaf["subject"] = dict(leaf["subject"], key_id=other["kid"])
    # Re-signing is impossible without the issuer key, so check the rule alone
    # on an otherwise intact chain: the mismatch must be reported.
    result = certificates.verify_chain(
        [leaf] + minted.chain[1:], service.trusted_root_key_ids()
    )
    assert not result.valid
    assert any("key_id does not match" in error for error in result.errors)


def test_genuine_chains_still_verify(service):
    minted = service.mint_agent(
        {"brand": "cursor", "repo_locale": "iac-bus", "role": "worker"}
    )
    assert service.verify_chain(minted.chain).valid


# -- F2, further cases -------------------------------------------------------


def _revoked(service, root):
    minted = service.mint_agent(
        {"brand": "cursor", "repo_locale": "iac-bus", "role": "orchestrator",
         "custody": "keychain"}
    )
    self_contained = service.issue_token(
        minted.agent["agent_uuid"], self_contained=True
    )["token"]
    authority = service.issue_token(
        minted.agent["agent_uuid"], self_contained=False
    )["token"]
    service.revoke_root(root["name"], reason="compromise")
    return minted, self_contained, authority


def test_a_revoked_root_is_no_longer_trusted(service, root):
    _revoked(service, root)
    assert root["key_id"] not in service.trusted_root_key_ids()


def test_a_revoked_root_leaves_jwks(service, root):
    _revoked(service, root)
    assert root["key_id"] not in {key["kid"] for key in service.jwks()["keys"]}


def test_a_revoked_root_leaves_the_published_endpoints(client, service, root):
    _revoked(service, root)
    jwks = client.get("/.well-known/keychain/jwks.json").json
    assert root["key_id"] not in {key["kid"] for key in jwks["keys"]}
    roots = client.get("/.well-known/keychain/roots.json").json["roots"]
    assert root["key_id"] not in {entry["key_id"] for entry in roots}


def test_tokens_through_a_revoked_root_fail(service, root):
    minted, self_contained, authority = _revoked(service, root)
    assert not service.verify_token(self_contained).valid
    assert not service.verify_token(authority).valid
    assert not service.verify_token(self_contained, check_revocation=False).valid
    assert not service.verify_chain(minted.chain).valid
    # An offline verifier that refreshes its trust list from KeyChain agrees.
    assert not tokens.verify_token(
        self_contained, trusted_root_key_ids=service.trusted_root_key_ids()
    ).valid


def test_no_token_is_issued_under_a_revoked_root(service, root):
    minted, _self_contained, _authority = _revoked(service, root)
    with pytest.raises(RevokedError):
        service.issue_token(minted.agent["agent_uuid"], self_contained=False)


def test_other_roots_keep_working_after_one_is_revoked(service, root):
    other, _certificate = service.bootstrap_root(name="second")
    _revoked(service, root)
    assert service.trusted_root_key_ids() == [other["key_id"]]
    minted = service.mint_agent(
        {"brand": "cursor", "repo_locale": "other", "role": "worker",
         "root": other["key_id"]}
    )
    assert service.verify_chain(minted.chain).valid
