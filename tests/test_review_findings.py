"""Reproductions of findings in docs/reviews/2026-12-17-patronus-review.md.

Each test states the secure behaviour and is marked ``xfail(strict=True)``
because the code does not have it yet. When a fix lands, the test starts
passing, strict mode turns that into a failure, and the marker must be removed
in the same change. Nothing here changes behaviour; it records it.
"""

import uuid

import pytest

from keychain import certificates, keys, tokens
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


@pytest.mark.xfail(
    strict=True,
    reason="F1: verify_chain trusts subject.key_id without checking it is the "
    "thumbprint of subject.public_key",
)
def test_a_root_that_lies_about_its_key_id_is_rejected(root):
    chain, _leaf_key, _subject = _forged_chain(root["key_id"])
    assert not certificates.verify_chain(chain, [root["key_id"]]).valid


@pytest.mark.xfail(strict=True, reason="F1 through the service token path")
def test_the_service_rejects_a_token_on_a_forged_chain(service, root):
    chain, leaf_key, subject = _forged_chain(root["key_id"])
    token = tokens.issue_token(
        leaf_key, subject, ["*"], audience="iac-bus", chain=chain
    )
    result = service.verify_token(
        token, audience="iac-bus", required_capabilities=["agent.mint"]
    )
    assert not result.valid


@pytest.mark.xfail(
    strict=True,
    reason="F2: revoke_root leaves the root in trusted_root_key_ids and JWKS",
)
def test_an_authority_signed_token_fails_after_its_root_is_revoked(service, root):
    minted = service.mint_agent(
        {"brand": "cursor", "repo_locale": "iac-bus", "role": "worker"}
    )
    token = service.issue_token(
        minted.agent["agent_uuid"], self_contained=False
    )["token"]
    service.revoke_root(root["key_id"])
    assert not service.verify_token(token).valid


@pytest.mark.xfail(strict=True, reason="F2: minting continues under a revoked root")
def test_minting_under_a_revoked_root_is_refused(service, root):
    service.revoke_root(root["key_id"])
    with pytest.raises(Exception):
        service.mint_agent(
            {"brand": "cursor", "repo_locale": "other", "role": "worker"}
        )
