"""Cross-implementation check: a ControllerReceipt produced by the TypeScript
HumanKey package (human-key-core, test/vectors/controller_receipt_example.json)
must verify here unchanged and must yield a Grant.
"""

import json
import os

from keychain import civic_lab as cl
from keychain import keys
from keychain.keys import load_public_jwk

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR = os.path.join(HERE, "vectors", "humankey_controller_receipt_example.json")


def _load():
    with open(VECTOR, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _lab(vector):
    action = vector["action"]
    receipt = vector["receipt"]
    public_key = load_public_jwk(vector["publicKeyJwk"])
    issuers = cl.TrustedIssuerRegistry()
    issuers.add(receipt["issuer"], cl.TYP_CONTROLLER_RECEIPT, public_key)
    clock = cl.FixedClock(vector["now"])
    status = cl.MemoryStatusReader()
    status.set_subject(
        action["polity"],
        action["subject"],
        cl.SubjectStatus(
            credential_epoch=receipt["credentialEpoch"],
            admission_epoch=1,
            eligibility_slot="slot-b",
            as_of=vector["now"],
        ),
    )
    policy = cl.MemoryPolicyReader()
    policy.set_standing(
        {
            "polity": action["polity"],
            "subject": action["subject"],
            "franchise": action["franchise"],
            "active": True,
            "eligibilitySlot": "slot-b",
            "admissionEpoch": 1,
        }
    )
    ctx = cl.Context(
        clock=clock,
        issuers=issuers,
        status=status,
        policy=policy,
        audience=action["aud"],
        polities=[action["polity"]],
        signer=cl.GrantSigner("keychain-lab", keys.generate_private_key()),
        ledger=cl.MemoryLedger(),
    )
    return action, policy, ctx


def test_kid_is_the_rfc7638_thumbprint_keychain_computes():
    vector = _load()
    public_key = load_public_jwk(vector["publicKeyJwk"])
    assert keys.public_jwk(public_key)["kid"] == vector["kid"]


def test_humankey_receipt_verifies_and_yields_a_grant():
    vector = _load()
    action, policy, ctx = _lab(vector)
    verified = cl.verify_controller(action, vector["jws"], ctx)
    assert not isinstance(verified, cl.Denial), verified
    standing = policy.standing(action["polity"], action["subject"], action["franchise"])
    issued = cl.authorize(action, verified, standing, ctx)
    assert not isinstance(issued, cl.Denial), issued


def test_humankey_receipt_with_altered_signature_is_refused():
    vector = _load()
    action, _policy, ctx = _lab(vector)
    jws = vector["jws"]
    tail = "AAAA" if not jws.endswith("AAAA") else "BBBB"
    denial = cl.verify_controller(action, jws[:-4] + tail, ctx)
    assert isinstance(denial, cl.Denial)
    assert denial.reason_code == cl.INVALID_SCHEMA


def test_the_vector_issuer_descriptor_loads_and_verifies_the_receipt():
    """The ``issuerDescriptor`` member is exactly what an operator feeds
    ``KEYCHAIN_CIVIC_ISSUERS`` or ``POST /civic/issuers``."""
    vector = _load()
    descriptor = cl.load_issuer_descriptor(vector["issuerDescriptor"])
    assert descriptor.kid == vector["kid"]
    assert descriptor.to_dict() == vector["issuerDescriptor"]
    action, policy, ctx = _lab(vector)
    ctx.issuers = cl.TrustedIssuerRegistry()
    ctx.issuers.add_descriptor(descriptor)
    verified = cl.verify_controller(action, vector["jws"], ctx)
    assert isinstance(verified, cl.VerifiedController), verified
