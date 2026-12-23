"""Signed revocation snapshots and verifier-side freshness (rung KC-3).

Review finding F3: a relying party had no authenticated, fresh revocation
state of its own. ``GET /revocations`` is an unsigned list behind the operator
token, so an offline verifier either trusted a stale copy or trusted nothing.

A :data:`TYP_SNAPSHOT` record fixes the first half. KeyChain signs, with a
trust-root key, the complete set of revoked key ids, certificate ids and agent
uuids together with the second it was issued. A verifier checks the signature
against a root it already pins (the same JWKS it uses for authority-signed
tokens) and then applies a *freshness bound*: a snapshot older than
``max_age_seconds`` is refused with ``STATUS_UNKNOWN``, because for a
consequential action "I have not heard from the revocation authority lately" is
not evidence that nothing was revoked. The default bound is 60 seconds.

The snapshot is complete rather than incremental so that a single verified
record answers "is X revoked right now?" with no dependency on earlier state.
"""

from . import keys
from .civic_lab import INVALID_SCHEMA, STATUS_UNKNOWN
from .errors import SignatureError, ValidationError
from .jws import decode_compact, sign_compact, verify_compact

TYP_SNAPSHOT = "keychain/RevocationSnapshot+jws"
DEFAULT_MAX_AGE_SECONDS = 60

#: How far in the future a snapshot's ``issuedAt`` may sit before it is
#: refused as not-yet-trustworthy (issuer and verifier clocks differ).
CLOCK_SKEW_SECONDS = 60

_MEMBERS = frozenset(
    {"issuer", "issuedAt", "revokedKeyIds", "revokedCertIds", "revokedAgents", "count"}
)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def build_snapshot(store, issuer, now):
    """The unsigned snapshot payload for ``store`` as of ``now`` (Unix seconds)."""
    if not _is_int(now) or now < 0:
        raise ValidationError("now must be a non-negative integer of Unix seconds")
    rows = store.list_revocations(limit=1000000)
    return {
        "issuer": issuer,
        "issuedAt": now,
        "revokedKeyIds": sorted({row["key_id"] for row in rows if row.get("key_id")}),
        "revokedCertIds": sorted({row["cert_id"] for row in rows if row.get("cert_id")}),
        "revokedAgents": sorted({row["agent_uuid"] for row in rows if row.get("agent_uuid")}),
        "count": len(rows),
    }


def sign_snapshot(payload, private_key):
    _parse_payload(payload)
    return sign_compact(private_key, TYP_SNAPSHOT, payload)


def _parse_payload(payload):
    if not isinstance(payload, dict) or set(payload) != _MEMBERS:
        raise ValidationError("snapshot must have exactly: %s" % ", ".join(sorted(_MEMBERS)))
    if not isinstance(payload["issuer"], str) or not payload["issuer"]:
        raise ValidationError("snapshot issuer must be a non-empty string")
    if not _is_int(payload["issuedAt"]) or payload["issuedAt"] < 0:
        raise ValidationError("snapshot issuedAt must be a non-negative integer")
    if not _is_int(payload["count"]) or payload["count"] < 0:
        raise ValidationError("snapshot count must be a non-negative integer")
    for member in ("revokedKeyIds", "revokedCertIds", "revokedAgents"):
        values = payload[member]
        if not isinstance(values, list) or any(
            not isinstance(value, str) or not value for value in values
        ):
            raise ValidationError("%s must be a list of non-empty strings" % member)
        if values != sorted(set(values)):
            raise ValidationError("%s must be sorted and unique" % member)
    return payload


class SnapshotVerification:
    """Outcome of :func:`verify_snapshot`.

    ``reason_code`` is ``None`` when valid, otherwise ``INVALID_SCHEMA``
    (malformed, wrong type, unknown key, bad signature) or ``STATUS_UNKNOWN``
    (well-signed but too old to act on).
    """

    __slots__ = ("valid", "reason_code", "errors", "payload", "age_seconds")

    def __init__(self, valid, reason_code=None, errors=None, payload=None, age_seconds=None):
        self.valid = valid
        self.reason_code = reason_code
        self.errors = list(errors or [])
        self.payload = payload
        self.age_seconds = age_seconds

    def __bool__(self):
        return self.valid

    def is_revoked(self, key_id=None, cert_id=None, agent_uuid=None):
        """Whether any given identifier is in a *valid* snapshot; never answers
        "no" from an invalid or stale one."""
        if not self.valid:
            raise ValidationError("cannot consult an invalid or stale snapshot")
        return (
            (key_id is not None and key_id in self.payload["revokedKeyIds"])
            or (cert_id is not None and cert_id in self.payload["revokedCertIds"])
            or (agent_uuid is not None and agent_uuid in self.payload["revokedAgents"])
        )

    def to_dict(self):
        result = {"valid": self.valid, "errors": self.errors}
        if self.reason_code is not None:
            result["reasonCode"] = self.reason_code
        if self.payload is not None:
            result["issuedAt"] = self.payload["issuedAt"]
            result["ageSeconds"] = self.age_seconds
        return result


def verify_snapshot(token, resolve_jwk, now, max_age_seconds=DEFAULT_MAX_AGE_SECONDS):
    """Verify a snapshot JWS and its freshness.

    ``resolve_jwk(kid)`` returns the pinned public JWK for a trust root or
    ``None``; it must never fetch a URL from the token. ``now`` is the verifier's
    clock in Unix seconds.
    """
    if not _is_int(now):
        raise ValidationError("now must be an integer of Unix seconds")
    if not _is_int(max_age_seconds) or max_age_seconds < 0:
        raise ValidationError("max_age_seconds must be a non-negative integer")
    try:
        decoded = decode_compact(token, expected_typ=TYP_SNAPSHOT)
        payload = _parse_payload(decoded.payload)
    except ValidationError as exc:
        return SnapshotVerification(False, INVALID_SCHEMA, [str(exc)])
    jwk = resolve_jwk(decoded.kid)
    if jwk is None:
        return SnapshotVerification(
            False, INVALID_SCHEMA, ["unknown snapshot signing key %r" % decoded.kid]
        )
    try:
        verify_compact(decoded, keys.load_public_jwk(jwk))
    except (SignatureError, ValidationError) as exc:
        return SnapshotVerification(False, INVALID_SCHEMA, ["snapshot signature: %s" % exc])

    age = now - payload["issuedAt"]
    if age > max_age_seconds:
        return SnapshotVerification(
            False, STATUS_UNKNOWN,
            ["snapshot is %d s old; bound is %d s" % (age, max_age_seconds)],
            payload=payload, age_seconds=age,
        )
    if age < -CLOCK_SKEW_SECONDS:
        return SnapshotVerification(
            False, STATUS_UNKNOWN,
            ["snapshot is issued %d s in the future" % -age],
            payload=payload, age_seconds=age,
        )
    return SnapshotVerification(True, payload=payload, age_seconds=age)
