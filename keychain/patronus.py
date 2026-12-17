"""Patronus records: canonical JSON, digests and Ed25519 signatures (rung KC-2).

This is the Python side of the shared ``packages/contracts`` format in the
``computenet-cloud`` repository. It is separate from KeyChain's own ``kc1``
certificates and tokens, which keep their own canonical form
(:mod:`keychain.canonical`) so existing documents keep verifying.

The rules, which must give the same bytes as the JavaScript reference:

* **Canonical JSON**: RFC 8785 (JCS) restricted to strings, safe integers
  (|n| <= 2**53 - 1), booleans, lists and dicts with string keys. Floats,
  ``None``, tuples, bytes, cycles and lone surrogates are refused rather than
  coerced, so two parties can never disagree about the bytes that were signed.
  Object keys sort by UTF-16 code units, as JCS requires.
* **Digest**: ``sha256:`` + lowercase hex SHA-256 of the canonical UTF-8 bytes.
* **Signature**: Ed25519 over ``patronus.v1.<type>\\n`` + the canonical JSON of
  the record without its ``signature`` member. The type prefix means a
  signature made for one kind of record never verifies as another.
* **Key id**: ``ed25519:`` + unpadded base64url of the 32-byte public key.
  Trust is explicit: :func:`verify_record` needs the list of trusted key ids.

:func:`verify_record` checks the signature block, the record type and version
and the signature. It does not validate the full JSON Schema of each record type;
a caller that accepts records from outside should also validate them against
``packages/contracts`` schemas. Depends only on ``cryptography``.
"""

import base64
import hashlib
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import ValidationError

DOMAIN = "patronus.v1."
VERSION = 1
ALGORITHM = "Ed25519"
RECORD_TYPES = ("Proposal", "Mandate", "ComputeJob", "Receipt", "SnapshotManifest")
MAX_SAFE_INTEGER = 2 ** 53 - 1

_TYPE_RE = re.compile(r"^[A-Za-z]+$")
_KEY_ID_RE = re.compile(r"^ed25519:([A-Za-z0-9_-]{43})$")
_SIGNATURE_VALUE_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")
_SIGNATURE_MEMBERS = frozenset({"alg", "keyId", "value"})

#: Short escapes JSON.stringify uses; every other control character is \\u00xx.
_SHORT_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}
_NEEDS_ESCAPE = re.compile(r'["\\\x00-\x1f]')


# -- canonical JSON -----------------------------------------------------------


def _fail(message):
    raise ValidationError("canonical JSON: %s" % message)


def _check_well_formed(text, what):
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        _fail("%s is not well-formed Unicode (lone surrogate)" % what)


def _escape_char(match):
    char = match.group(0)
    return _SHORT_ESCAPES.get(char) or "\\u%04x" % ord(char)


def _encode_string(text, what="string"):
    _check_well_formed(text, what)
    return '"' + _NEEDS_ESCAPE.sub(_escape_char, text) + '"'


def _utf16_sort_key(key):
    # Big-endian UTF-16 bytes compare in the same order as UTF-16 code units.
    return key.encode("utf-16-be")


def _encode(value, active):
    if isinstance(value, bool):  # before int: bool is a subclass of int
        return "true" if value else "false"
    if isinstance(value, int):
        if -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            return str(value)
        _fail("only safe integers are allowed, got %d" % value)
    if isinstance(value, str):
        return _encode_string(value)
    if value is None:
        _fail("null is not allowed; omit the field")
    if isinstance(value, float):
        _fail("floats are not allowed, got %r; use integer minor units" % value)
    if not isinstance(value, (list, dict)):
        _fail("type %s is not allowed" % type(value).__name__)

    marker = id(value)
    if marker in active:
        _fail("cycle")
    active.add(marker)
    try:
        if isinstance(value, list):
            return "[" + ",".join(_encode(item, active) for item in value) + "]"
        for key in value:
            if not isinstance(key, str):
                _fail("object keys must be strings, got %s" % type(key).__name__)
            _check_well_formed(key, "key")
        return "{" + ",".join(
            _encode_string(key, "key") + ":" + _encode(value[key], active)
            for key in sorted(value, key=_utf16_sort_key)
        ) + "}"
    finally:
        active.discard(marker)


def canonicalize(value):
    """The canonical JSON text of ``value``; raises :class:`ValidationError`."""
    return _encode(value, set())


def digest_bytes(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def digest(value):
    """``sha256:<hex>`` of the canonical UTF-8 bytes of ``value``."""
    return digest_bytes(canonicalize(value).encode("utf-8"))


def _reject_duplicates(pairs):
    result = {}
    for key, item in pairs:
        if key in result:
            raise ValidationError("duplicate key %r" % key)
        result[key] = item
    return result


def _reject_float(text):
    raise ValidationError("floats are not allowed, got %s" % text)


def _reject_constant(text):
    raise ValidationError("%s is not allowed" % text)


def parse_record(text):
    """Parse wire JSON into a record, refusing what canonical JSON cannot hold.

    Duplicate keys, floats, exponents and NaN/Infinity are refused here, because
    after ``json.loads`` they are silently collapsed or coerced. ``null`` and
    out-of-range integers are refused when the record is canonicalized.
    """
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8")
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except ValueError as exc:  # json.JSONDecodeError is a ValueError
        raise ValidationError("record is not valid JSON: %s" % exc) from exc
    if not isinstance(value, dict):
        raise ValidationError("a record must be a JSON object")
    return value


# -- keys ---------------------------------------------------------------------


def _b64u_encode(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode_exact(text, size, what):
    """Decode unpadded base64url, refusing any second spelling of the same bytes."""
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as exc:
        raise ValidationError("%s is not base64url" % what) from exc
    if len(raw) != size or _b64u_encode(raw) != text:
        raise ValidationError("%s is not the canonical encoding of %d bytes" % (what, size))
    return raw


def key_id_of(public_key):
    """``ed25519:`` + base64url of the raw public key."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("only Ed25519 public keys are supported")
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return "ed25519:" + _b64u_encode(raw)


def public_key_from_key_id(key_id):
    match = _KEY_ID_RE.match(key_id) if isinstance(key_id, str) else None
    if match is None:
        raise ValidationError("not an Ed25519 key id: %r" % (key_id,))
    raw = _b64u_decode_exact(match.group(1), 32, "key id")
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise ValidationError("key id does not hold an Ed25519 public key") from exc


# -- signing ------------------------------------------------------------------


def _unsigned(record):
    return {key: value for key, value in record.items() if key != "signature"}


def signing_bytes(record):
    """``patronus.v1.<type>\\n`` + canonical JSON of the record minus ``signature``."""
    if not isinstance(record, dict):
        raise ValidationError("a record must be an object")
    record_type = record.get("type")
    if not isinstance(record_type, str) or not _TYPE_RE.match(record_type):
        raise ValidationError("record needs a type of ASCII letters")
    text = "%s%s\n%s" % (DOMAIN, record_type, canonicalize(_unsigned(record)))
    return text.encode("utf-8")


def sign_record(record, private_key):
    """A copy of ``record`` signed with an Ed25519 private key.

    Any existing ``signature`` is replaced; the input is not changed.
    """
    value = _b64u_encode(private_key.sign(signing_bytes(record)))
    signed = _unsigned(record)
    signed["signature"] = {
        "alg": ALGORITHM,
        "keyId": key_id_of(private_key.public_key()),
        "value": value,
    }
    return signed


class Verification:
    """Outcome of :func:`verify_record`; truthy only when ``ok``.

    ``reason`` is one of ``invalid``, ``unsigned``, ``untrusted-key`` and
    ``bad-signature``, as in the JavaScript reference.
    """

    __slots__ = ("ok", "reason")

    def __init__(self, ok, reason=None):
        self.ok = ok
        self.reason = reason

    def __bool__(self):
        return self.ok

    def __repr__(self):
        return "Verification(ok=%r, reason=%r)" % (self.ok, self.reason)

    def to_dict(self):
        return {"ok": True} if self.ok else {"ok": False, "reason": self.reason}


def verify_record(record, trusted_key_ids):
    """Verify a Patronus record's signature against explicitly trusted key ids.

    ``trusted_key_ids`` must be a list, tuple, set or frozenset; a bare string is
    refused because ``in`` would then be a substring test. Malformed input never
    raises: it returns ``Verification(False, "invalid")``.
    """
    if isinstance(trusted_key_ids, (str, bytes)) or not isinstance(
        trusted_key_ids, (list, tuple, set, frozenset)
    ):
        raise TypeError("verify_record needs trusted_key_ids as a list of key ids")
    if not isinstance(record, dict):
        return Verification(False, "invalid")
    signature = record.get("signature")
    if signature is None:
        return Verification(False, "unsigned")
    if (
        not isinstance(signature, dict)
        or set(signature) != _SIGNATURE_MEMBERS
        or signature.get("alg") != ALGORITHM
        or not isinstance(signature.get("keyId"), str)
        or not _KEY_ID_RE.match(signature["keyId"])
        or not isinstance(signature.get("value"), str)
        or not _SIGNATURE_VALUE_RE.match(signature["value"])
    ):
        return Verification(False, "invalid")
    if record.get("type") not in RECORD_TYPES:
        return Verification(False, "invalid")
    version = record.get("version")
    if isinstance(version, bool) or version != VERSION:
        return Verification(False, "invalid")
    try:
        payload = signing_bytes(record)
        raw_signature = _b64u_decode_exact(signature["value"], 64, "signature")
        public_key = public_key_from_key_id(signature["keyId"])
    except ValidationError:
        return Verification(False, "invalid")
    if signature["keyId"] not in trusted_key_ids:
        return Verification(False, "untrusted-key")
    try:
        public_key.verify(raw_signature, payload)
    except InvalidSignature:
        return Verification(False, "bad-signature")
    return Verification(True)
