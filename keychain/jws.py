"""Compact EdDSA JWS for typed records (civic-lab receipts and grants,
revocation snapshots).

This is the small, strict subset of RFC 7515 the cross-repository adapters
need, kept apart from :mod:`keychain.tokens` because capability tokens carry
kc1-specific claims and a certificate chain, while these records are plain
signed JSON objects that another repository must be able to produce and verify
with any JOSE library.

Rules, so that two implementations never disagree about what was signed:

* The protected header is exactly ``{"alg": "EdDSA", "kid": ..., "typ": ...}``.
  ``typ`` names the record type; a signature made over one type never verifies
  as another because the header is part of the signing input.
* ``kid`` is the RFC 7638 thumbprint of the signer's OKP JWK, the same key id
  the rest of KeyChain uses, so a verifier that already pins KeyChain roots
  can reuse them.
* The payload segment is the RFC 8785 (JCS) canonical form of the claims
  (:func:`keychain.patronus.canonicalize`). Verification re-canonicalizes the
  parsed claims and refuses a payload whose bytes differ, so duplicate keys,
  floats, insignificant whitespace and alternative key orders are all rejected
  instead of silently accepted.
* Keys never come from the token. The caller resolves ``kid`` against keys it
  configured; :func:`verify_compact` only checks the signature with the key it
  was handed and that the key really has that ``kid``.
"""

from . import keys
from .canonical import b64u_decode, b64u_encode
from .errors import SignatureError, ValidationError
from .patronus import canonicalize, parse_record

ALGORITHM = keys.JWS_ALGORITHM
_HEADER_MEMBERS = frozenset({"alg", "kid", "typ"})


def _canonical_segment(value):
    return b64u_encode(canonicalize(value).encode("utf-8"))


def _decode_exact(segment, what):
    """Decode a base64url segment, refusing any non-canonical spelling."""
    raw = b64u_decode(segment)
    if b64u_encode(raw) != segment:
        raise ValidationError("%s segment is not canonical base64url" % what)
    return raw


def key_id_of(public_key):
    """The ``kid`` :func:`sign_compact` puts in the header for ``public_key``."""
    return keys.public_jwk(public_key)["kid"]


def sign_compact(private_key, typ, payload):
    """Sign ``payload`` (a JSON object) as a compact JWS of type ``typ``."""
    if not isinstance(typ, str) or not typ:
        raise ValidationError("typ must be a non-empty string")
    if not isinstance(payload, dict):
        raise ValidationError("payload must be a JSON object")
    header = {"alg": ALGORITHM, "kid": key_id_of(private_key.public_key()), "typ": typ}
    signing_input = "%s.%s" % (_canonical_segment(header), _canonical_segment(payload))
    signature = keys.sign(private_key, signing_input.encode("ascii"))
    return "%s.%s" % (signing_input, signature)


class Decoded:
    """A split compact JWS: parsed header and payload, nothing verified yet."""

    __slots__ = ("header", "payload", "signature", "signing_input")

    def __init__(self, header, payload, signature, signing_input):
        self.header = header
        self.payload = payload
        self.signature = signature
        self.signing_input = signing_input

    @property
    def typ(self):
        return self.header["typ"]

    @property
    def kid(self):
        return self.header["kid"]


def decode_compact(token, expected_typ=None):
    """Split and strictly parse a compact JWS without checking its signature.

    Raises :class:`ValidationError` when the token is malformed, when the
    header is not exactly ``alg``/``kid``/``typ`` with ``alg`` EdDSA, when the
    payload is not canonical JSON, or when ``expected_typ`` is given and the
    header's ``typ`` differs.
    """
    if not isinstance(token, str):
        raise ValidationError("record must be a compact JWS string")
    parts = token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise ValidationError("record must have three dot-separated segments")
    header_raw = _decode_exact(parts[0], "header")
    payload_raw = _decode_exact(parts[1], "payload")
    header = parse_record(header_raw)
    payload = parse_record(payload_raw)
    if set(header) != _HEADER_MEMBERS:
        raise ValidationError("protected header must be exactly alg, kid and typ")
    if header["alg"] != ALGORITHM:
        raise ValidationError("unsupported alg %r" % (header["alg"],))
    if not isinstance(header["kid"], str) or not header["kid"]:
        raise ValidationError("kid must be a non-empty string")
    if not isinstance(header["typ"], str) or not header["typ"]:
        raise ValidationError("typ must be a non-empty string")
    if canonicalize(header).encode("utf-8") != header_raw:
        raise ValidationError("protected header is not canonical JSON")
    if canonicalize(payload).encode("utf-8") != payload_raw:
        raise ValidationError("payload is not canonical JSON")
    if expected_typ is not None and header["typ"] != expected_typ:
        raise ValidationError(
            "record type is %r, expected %r" % (header["typ"], expected_typ)
        )
    signing_input = ("%s.%s" % (parts[0], parts[1])).encode("ascii")
    return Decoded(header, payload, parts[2], signing_input)


def verify_compact(decoded, public_key):
    """Check ``decoded`` against ``public_key``; raises on failure.

    The key id is recomputed from the key, never taken from the header, so a
    caller that resolved the wrong key for a ``kid`` is caught here too.
    """
    if key_id_of(public_key) != decoded.kid:
        raise SignatureError("kid does not match the verifying key")
    keys.verify(public_key, decoded.signature, decoded.signing_input)
    return decoded.payload
