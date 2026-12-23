"""The vendorable verifier: what a relying party needs and nothing else.

``pip install "keychain-network @ git+https://github.com/lehelkovach/key-chain-network"``
(or copying ``keychain/`` into your tree) gives you this package with
``cryptography`` as its only dependency. Nothing here imports Flask, SQLite,
the store, the service or the CLI; ``tests/test_package_isolation.py`` runs
it in a subprocess with those modules blocked to keep it that way.

The four entry points, each pure and offline, each refusing to answer from a
key it was not handed:

``verify_grant(action, grant, status, ctx)``
    GovernChain's check of a KeyChain Grant against the action it covers and
    the subject's current status; ``VerifiedIntent`` or ``Denial``.
``verify_record(record, trusted_key_ids)``
    Signature check of a Patronus record in the shared contracts format.
``verify_revocation_snapshot(token, resolve_jwk, now, max_age_seconds=60)``
    A root-signed ``keychain/RevocationSnapshot+jws`` and its freshness.
``load_issuer_descriptor(descriptor)``
    Parse ``{issuer, typ, kid, publicKeyJwk}`` as published at
    ``/.well-known/civic-lab/issuer.json`` and check ``kid`` is the key's
    RFC 7638 thumbprint; feed the result to ``TrustedIssuerRegistry``.

The supporting types a verifier needs to build its ``Context`` are
re-exported so a consumer imports one module. ``docs/CIVIC-LAB-ADAPTER.md``
has the worked example.
"""

from ..civic_lab import (
    ACCEPTED,
    ALREADY_CAST,
    BINDING_MISMATCH,
    EXPIRED,
    HUMAN_REQUIRED,
    INVALID_SCHEMA,
    PROFILE,
    REASON_CODES,
    REVOKED,
    STATUS_UNKNOWN,
    TYP_CONTROLLER_RECEIPT,
    TYP_GRANT,
    TYP_READ_MANDATE,
    WRONG_SCOPE,
    Context,
    Denial,
    FixedClock,
    GrantedRead,
    IssuerDescriptor,
    MandateStatus,
    SubjectStatus,
    SystemClock,
    TrustedIssuerRegistry,
    VerifiedIntent,
    action_digest,
    authorize_read,
    issuer_descriptor,
    load_issuer_descriptor,
    parse_action,
    verify_grant,
)
from ..errors import SignatureError, ValidationError
from ..jws import decode_compact, key_id_of, verify_compact
from ..keys import load_public_jwk, public_jwk
from ..patronus import verify_record
from ..revocation import TYP_SNAPSHOT, SnapshotVerification
from ..revocation import verify_snapshot as verify_revocation_snapshot

__all__ = [
    "verify_grant",
    "verify_record",
    "verify_revocation_snapshot",
    "load_issuer_descriptor",
    "authorize_read",
    "issuer_descriptor",
    "action_digest",
    "parse_action",
    "Context",
    "Denial",
    "FixedClock",
    "SystemClock",
    "TrustedIssuerRegistry",
    "IssuerDescriptor",
    "SubjectStatus",
    "MandateStatus",
    "VerifiedIntent",
    "GrantedRead",
    "SnapshotVerification",
    "decode_compact",
    "verify_compact",
    "key_id_of",
    "load_public_jwk",
    "public_jwk",
    "SignatureError",
    "ValidationError",
    "PROFILE",
    "TYP_CONTROLLER_RECEIPT",
    "TYP_GRANT",
    "TYP_READ_MANDATE",
    "TYP_SNAPSHOT",
    "REASON_CODES",
    "ACCEPTED",
    "INVALID_SCHEMA",
    "BINDING_MISMATCH",
    "WRONG_SCOPE",
    "EXPIRED",
    "REVOKED",
    "HUMAN_REQUIRED",
    "STATUS_UNKNOWN",
    "ALREADY_CAST",
]
