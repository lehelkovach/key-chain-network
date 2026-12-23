"""The civic-lab/0.1 verifier: KeyChain's side of the cross-repository contract.

``docs/INTEGRATION-PROFILE.md`` fixes one scenario shared by three
repositories. HumanKey issues a *ControllerReceipt* saying a verified human
approved one immutable *action*; KeyChain checks it, checks the member's
*Standing* and *status*, and issues a short-lived *Grant*; GovernChain verifies
the grant and records exactly one effect. This module implements every step so
that the same code can run the offline fixture end to end, but each function is
written for the party that owns it:

``verify_controller``  HumanKey -> KeyChain      receipt in, VerifiedController out
``authorize``          KeyChain                  VerifiedController + Standing -> Grant
``verify_grant``       KeyChain -> GovernChain   grant in, VerifiedIntent out
``authorize_read``     agent -> GovernChain      read mandate in, GrantedRead out
``consume``            GovernChain               one effect per request, slot and grant

Every function returns either a verified value or a :class:`Denial` carrying
one of the profile's stable public reason codes. The diagnostic text on a
denial is for the operator's log and is never part of the public result.

What is deliberately *not* here: no HTTP, no key discovery, no mutable
registries. Keys, the clock, the status store, the policy adapter and the use
ledger are injected through :class:`Context`; the in-memory implementations in
this module are the test-only fixtures the handoff asks for. Signed records are
compact JWS (:mod:`keychain.jws`) with distinct ``typ`` values, so a receipt
can never be replayed as a grant or a read mandate as either.
"""

import hashlib
import re
import threading
import time
import uuid

from . import keys
from .canonical import b64u_encode
from .errors import ConflictError, SignatureError, ValidationError
from .jws import decode_compact, key_id_of, sign_compact, verify_compact
from .patronus import canonicalize, parse_record

PROFILE = "civic-lab/0.1"
DIGEST_PREFIX = "civic-lab/0.1/action\n"

ACTION_BALLOT_CAST = "ballot.cast"
ACTION_EXPLANATION_READ = "explanation.read"
ACTIONS = (ACTION_BALLOT_CAST, ACTION_EXPLANATION_READ)

ACTOR_HUMAN = "human"
ACTOR_AGENT = "agent"
ACTOR_KINDS = (ACTOR_HUMAN, ACTOR_AGENT)

CHOICES = ("yes", "no", "abstain")

#: Action lifetime bounds in seconds; lab parameters, per the profile.
MIN_LIFETIME_SECONDS = 1
MAX_LIFETIME_SECONDS = 120

#: Default lifetime KeyChain gives a grant, before clipping to the action and
#: receipt expiries. Shorter than the action bound on purpose.
DEFAULT_GRANT_TTL_SECONDS = 60

#: Status evidence older than this is treated as unknown for consequential
#: actions (KC-3: revocation freshness).
DEFAULT_MAX_STATUS_AGE_SECONDS = 60

#: Protected ``typ`` header of each signed record.
TYP_CONTROLLER_RECEIPT = "civic-lab/ControllerReceipt+jws"
TYP_GRANT = "civic-lab/Grant+jws"
TYP_READ_MANDATE = "civic-lab/ReadMandate+jws"

# -- public reason codes -------------------------------------------------------

INVALID_SCHEMA = "INVALID_SCHEMA"
BINDING_MISMATCH = "BINDING_MISMATCH"
WRONG_SCOPE = "WRONG_SCOPE"
EXPIRED = "EXPIRED"
REVOKED = "REVOKED"
HUMAN_REQUIRED = "HUMAN_REQUIRED"
STATUS_UNKNOWN = "STATUS_UNKNOWN"
ALREADY_CAST = "ALREADY_CAST"
REASON_CODES = (
    INVALID_SCHEMA,
    BINDING_MISMATCH,
    WRONG_SCOPE,
    EXPIRED,
    REVOKED,
    HUMAN_REQUIRED,
    STATUS_UNKNOWN,
    ALREADY_CAST,
)

#: Outcome reason code for an accepted effect.
ACCEPTED = "ACCEPTED"

_IDENTIFIER_RE = re.compile(r"^[\x21-\x7e]{1,128}$")

_BALLOT_KEYS = frozenset(
    {
        "profile", "request", "aud", "polity", "action", "actorKind", "subject",
        "motion", "charter", "franchise", "deliberation", "choice", "issuedAt",
        "expiresAt",
    }
)
_READ_KEYS = frozenset(
    {"profile", "request", "aud", "polity", "action", "actorKind", "resource",
     "issuedAt", "expiresAt"}
)
_RECEIPT_KEYS = frozenset(
    {
        "profile", "issuer", "receiptId", "subject", "polity", "request",
        "actionDigest", "aud", "verifiedAt", "expiresAt", "credentialEpoch",
        "userVerified",
    }
)
_GRANT_KEYS = frozenset(
    {
        "profile", "issuer", "grantId", "receiptId", "subject", "actorKind",
        "polity", "request", "actionDigest", "aud", "issuedAt", "expiresAt",
        "credentialEpoch", "admissionEpoch",
    }
)
_STANDING_KEYS = frozenset(
    {"polity", "subject", "franchise", "active", "eligibilitySlot", "admissionEpoch"}
)
_MANDATE_KEYS = frozenset(
    {
        "profile", "issuer", "mandateId", "principal", "agent", "polity", "aud",
        "action", "resources", "depth", "issuedAt", "expiresAt",
    }
)


class Denial:
    """A refused request: a stable public code plus a restricted diagnostic.

    Falsy, so ``if not result:`` reads naturally. :meth:`to_dict` is the public
    shape; ``diagnostic`` is for the operator's log and must not be returned to
    the caller, because it can name the exact check that failed.
    """

    __slots__ = ("reason_code", "diagnostic")

    def __init__(self, reason_code, diagnostic):
        if reason_code not in REASON_CODES:
            raise ValueError("unknown reason code %r" % (reason_code,))
        self.reason_code = reason_code
        self.diagnostic = diagnostic

    def __bool__(self):
        return False

    def __repr__(self):
        return "Denial(%s: %s)" % (self.reason_code, self.diagnostic)

    def to_dict(self):
        return {"ok": False, "reasonCode": self.reason_code}


# -- strict parsing ------------------------------------------------------------


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _require_identifier(record, key):
    value = record.get(key)
    if not isinstance(value, str) or not _IDENTIFIER_RE.match(value):
        raise ValidationError("%s must be a non-empty printable ASCII identifier" % key)
    return value


def _require_int(record, key):
    value = record.get(key)
    if not _is_int(value) or value < 0:
        raise ValidationError("%s must be a non-negative integer" % key)
    return value


def _require_keys(record, expected, what):
    if not isinstance(record, dict):
        raise ValidationError("%s must be a JSON object" % what)
    present = set(record)
    extra = present - expected
    if extra:
        raise ValidationError(
            "%s has unknown field(s): %s" % (what, ", ".join(sorted(extra)))
        )
    missing = expected - present
    if missing:
        raise ValidationError(
            "%s is missing field(s): %s" % (what, ", ".join(sorted(missing)))
        )


def _require_profile(record, what):
    if record.get("profile") != PROFILE:
        raise ValidationError("%s profile must be %s" % (what, PROFILE))


def _require_window(record, start_key, end_key, what):
    start = _require_int(record, start_key)
    end = _require_int(record, end_key)
    lifetime = end - start
    if lifetime < MIN_LIFETIME_SECONDS or lifetime > MAX_LIFETIME_SECONDS:
        raise ValidationError(
            "%s lifetime must be %d-%d seconds, got %d"
            % (what, MIN_LIFETIME_SECONDS, MAX_LIFETIME_SECONDS, lifetime)
        )


def _as_object(value, what):
    if isinstance(value, (str, bytes, bytearray)):
        return parse_record(value)
    if not isinstance(value, dict):
        raise ValidationError("%s must be a JSON object" % what)
    return dict(value)


def parse_action(action):
    """Strictly parse an action; returns a copy or raises :class:`ValidationError`.

    ``ballot.cast`` and ``explanation.read`` have fixed, disjoint key sets. A
    read can never carry ``subject`` or ``choice``, so no field of a read action
    can be reinterpreted as a write; any other ``action`` value is refused.
    """
    action = _as_object(action, "action")
    kind = action.get("action")
    if kind == ACTION_BALLOT_CAST:
        _require_keys(action, _BALLOT_KEYS, "ballot.cast action")
    elif kind == ACTION_EXPLANATION_READ:
        _require_keys(action, _READ_KEYS, "explanation.read action")
    else:
        raise ValidationError("unknown action %r" % (kind,))
    _require_profile(action, "action")
    for key in ("request", "aud", "polity"):
        _require_identifier(action, key)
    if action["actorKind"] not in ACTOR_KINDS:
        raise ValidationError("actorKind must be one of %s" % ", ".join(ACTOR_KINDS))
    if kind == ACTION_BALLOT_CAST:
        for key in ("subject", "motion", "charter", "franchise", "deliberation"):
            _require_identifier(action, key)
        if action["choice"] not in CHOICES:
            raise ValidationError("choice must be one of %s" % ", ".join(CHOICES))
    else:
        _require_identifier(action, "resource")
    _require_window(action, "issuedAt", "expiresAt", "action")
    return action


def action_digest(action):
    """``base64url(SHA-256("civic-lab/0.1/action\\n" + JCS(action)))``, unpadded.

    The digest is over whatever object is passed, so the vectors in
    ``tests/vectors/civic_lab_v0_1.json`` reproduce regardless of parsing; the
    verifier functions always parse first.
    """
    text = DIGEST_PREFIX + canonicalize(action)
    return b64u_encode(hashlib.sha256(text.encode("utf-8")).digest())


def parse_standing(standing):
    """Strictly parse a Standing record from the admission store."""
    standing = _as_object(standing, "standing")
    _require_keys(standing, _STANDING_KEYS, "standing")
    for key in ("polity", "subject", "franchise", "eligibilitySlot"):
        _require_identifier(standing, key)
    if not isinstance(standing["active"], bool):
        raise ValidationError("standing active must be a boolean")
    _require_int(standing, "admissionEpoch")
    return standing


def _parse_receipt_payload(payload):
    _require_keys(payload, _RECEIPT_KEYS, "controller receipt")
    _require_profile(payload, "controller receipt")
    for key in ("issuer", "receiptId", "subject", "polity", "request", "aud"):
        _require_identifier(payload, key)
    if not isinstance(payload["actionDigest"], str) or not re.match(
        r"^[A-Za-z0-9_-]{43}$", payload["actionDigest"]
    ):
        raise ValidationError("actionDigest must be 43 base64url characters")
    _require_int(payload, "verifiedAt")
    _require_int(payload, "expiresAt")
    _require_int(payload, "credentialEpoch")
    if not isinstance(payload["userVerified"], bool):
        raise ValidationError("userVerified must be a boolean")
    return payload


def _parse_grant_payload(payload):
    _require_keys(payload, _GRANT_KEYS, "grant")
    _require_profile(payload, "grant")
    for key in ("issuer", "grantId", "receiptId", "subject", "polity", "request", "aud"):
        _require_identifier(payload, key)
    if payload["actorKind"] not in ACTOR_KINDS:
        raise ValidationError("grant actorKind must be one of %s" % ", ".join(ACTOR_KINDS))
    if not isinstance(payload["actionDigest"], str) or not re.match(
        r"^[A-Za-z0-9_-]{43}$", payload["actionDigest"]
    ):
        raise ValidationError("actionDigest must be 43 base64url characters")
    for key in ("issuedAt", "expiresAt", "credentialEpoch", "admissionEpoch"):
        _require_int(payload, key)
    if payload["expiresAt"] <= payload["issuedAt"]:
        raise ValidationError("grant must expire after it is issued")
    return payload


def _parse_mandate_payload(payload):
    _require_keys(payload, _MANDATE_KEYS, "read mandate")
    _require_profile(payload, "read mandate")
    for key in ("issuer", "mandateId", "principal", "agent", "polity", "aud"):
        _require_identifier(payload, key)
    if payload["action"] != ACTION_EXPLANATION_READ:
        raise ValidationError("a read mandate must have action %s" % ACTION_EXPLANATION_READ)
    resources = payload["resources"]
    if not isinstance(resources, list) or not resources:
        raise ValidationError("resources must be a non-empty list")
    for resource in resources:
        if not isinstance(resource, str) or not _IDENTIFIER_RE.match(resource):
            raise ValidationError("every resource must be a printable ASCII identifier")
    if len(set(resources)) != len(resources):
        raise ValidationError("resources must be unique")
    if payload["depth"] != 0 or isinstance(payload["depth"], bool):
        raise ValidationError("a read mandate cannot be delegated: depth must be 0")
    _require_int(payload, "issuedAt")
    _require_int(payload, "expiresAt")
    if payload["expiresAt"] <= payload["issuedAt"]:
        raise ValidationError("mandate must expire after it is issued")
    return payload


# -- injected dependencies -----------------------------------------------------


class FixedClock:
    """A clock pinned to one instant, for deterministic fixtures."""

    def __init__(self, now):
        if not _is_int(now):
            raise ValidationError("clock time must be an integer of Unix seconds")
        self._now = now

    def now(self):
        return self._now

    def advance(self, seconds):
        self._now += seconds
        return self._now


class SystemClock:
    def now(self):
        return int(time.time())


#: Members of an issuer descriptor, the out-of-band record one party publishes
#: so another can pin its key: ``{issuer, typ, kid, publicKeyJwk}``.
_DESCRIPTOR_KEYS = frozenset({"issuer", "typ", "kid", "publicKeyJwk"})
_DESCRIPTOR_JWK_KEYS = frozenset({"kty", "crv", "x"})
TYPS = (TYP_CONTROLLER_RECEIPT, TYP_GRANT, TYP_READ_MANDATE)


class IssuerDescriptor:
    """A pinned ``(issuer, typ, kid)`` and the public key behind it.

    Only :func:`load_issuer_descriptor` builds one, so ``kid`` is always the
    RFC 7638 thumbprint of ``public_key``.
    """

    __slots__ = ("issuer", "typ", "kid", "public_key")

    def __init__(self, issuer, typ, kid, public_key):
        self.issuer = issuer
        self.typ = typ
        self.kid = kid
        self.public_key = public_key

    @property
    def public_jwk(self):
        """The bare OKP JWK (``kty``, ``crv``, ``x``) with no ``kid`` member."""
        jwk = keys.public_jwk(self.public_key)
        return {"kty": jwk["kty"], "crv": jwk["crv"], "x": jwk["x"]}

    def to_dict(self):
        return {
            "issuer": self.issuer,
            "typ": self.typ,
            "kid": self.kid,
            "publicKeyJwk": self.public_jwk,
        }


def load_issuer_descriptor(descriptor):
    """Strictly parse an issuer descriptor and check its ``kid``.

    The shape is exactly ``{issuer, typ, kid, publicKeyJwk: {kty, crv, x}}``
    (the ``issuerDescriptor`` member of the HumanKey vector). ``typ`` must be
    one of the civic-lab record types and ``kid`` must equal the RFC 7638
    thumbprint of ``publicKeyJwk``; a descriptor whose ``kid`` names another
    key is refused rather than corrected, because a verifier that trusted it
    would resolve the wrong key for every record. Raises
    :class:`ValidationError`; returns :class:`IssuerDescriptor`.
    """
    descriptor = _as_object(descriptor, "issuer descriptor")
    _require_keys(descriptor, _DESCRIPTOR_KEYS, "issuer descriptor")
    issuer = _require_identifier(descriptor, "issuer")
    typ = descriptor["typ"]
    if typ not in TYPS:
        raise ValidationError("issuer descriptor typ must be one of %s" % ", ".join(TYPS))
    kid = _require_identifier(descriptor, "kid")
    jwk = descriptor["publicKeyJwk"]
    _require_keys(jwk, _DESCRIPTOR_JWK_KEYS, "issuer descriptor publicKeyJwk")
    public_key = keys.load_public_jwk(jwk)
    if key_id_of(public_key) != kid:
        raise ValidationError(
            "issuer descriptor kid %r is not the RFC 7638 thumbprint of publicKeyJwk (%s)"
            % (kid, key_id_of(public_key))
        )
    return IssuerDescriptor(issuer, typ, kid, public_key)


def issuer_descriptor(issuer, typ, public_key):
    """The descriptor a party publishes for one of its own signing keys."""
    if typ not in TYPS:
        raise ValidationError("typ must be one of %s" % ", ".join(TYPS))
    if not isinstance(issuer, str) or not _IDENTIFIER_RE.match(issuer):
        raise ValidationError("issuer must be a non-empty printable ASCII identifier")
    return IssuerDescriptor(issuer, typ, key_id_of(public_key), public_key)


class TrustedIssuerRegistry:
    """Which public key may sign which record type on behalf of which issuer.

    Keys are configured by the operator and looked up by
    ``(issuer, typ, kid)``. Nothing in a token can add a key here. A key can be
    *retired*: it stays on record so historical evidence still verifies, but
    :meth:`resolve` refuses it for new authorization and reports it as revoked.
    """

    def __init__(self):
        self._keys = {}

    def add(self, issuer, typ, public_key, retired=False):
        """Trust ``public_key`` to sign records of ``typ`` for ``issuer``."""
        kid = key_id_of(public_key)
        self._keys[(issuer, typ, kid)] = {"key": public_key, "retired": bool(retired)}
        return kid

    def add_descriptor(self, descriptor, retired=False):
        """Trust the key an :class:`IssuerDescriptor` (or its JSON) describes."""
        if not isinstance(descriptor, IssuerDescriptor):
            descriptor = load_issuer_descriptor(descriptor)
        return self.add(descriptor.issuer, descriptor.typ, descriptor.public_key,
                        retired=retired)

    def retire(self, issuer, typ, kid):
        entry = self._keys.get((issuer, typ, kid))
        if entry is None:
            raise ValidationError("no such trusted key")
        entry["retired"] = True

    def lookup(self, issuer, typ, kid):
        """The raw entry, or ``None``: used for historical verification."""
        return self._keys.get((issuer, typ, kid))

    def resolve(self, issuer, typ, kid):
        """The key for current authorization: ``(public_key, None)`` or
        ``(None, Denial)``."""
        entry = self._keys.get((issuer, typ, kid))
        if entry is None:
            return None, Denial(
                INVALID_SCHEMA,
                "no trusted %s key %s for issuer %s" % (typ, kid, issuer),
            )
        if entry["retired"]:
            return None, Denial(REVOKED, "issuer key %s is retired" % kid)
        return entry["key"], None


class SubjectStatus:
    """Current status of one participant in one polity, from the status store.

    ``as_of`` is when this state was attested, in Unix seconds; the verifier
    refuses it once it is older than the configured bound.
    """

    __slots__ = (
        "credential_epoch", "admission_epoch", "eligibility_slot", "revoked",
        "suspended", "as_of",
    )

    def __init__(self, credential_epoch, admission_epoch, eligibility_slot, as_of,
                 revoked=False, suspended=False):
        self.credential_epoch = credential_epoch
        self.admission_epoch = admission_epoch
        self.eligibility_slot = eligibility_slot
        self.as_of = as_of
        self.revoked = revoked
        self.suspended = suspended


class MandateStatus:
    __slots__ = ("revoked", "as_of")

    def __init__(self, as_of, revoked=False):
        self.as_of = as_of
        self.revoked = revoked


class MemoryStatusReader:
    """Test-only status store. ``available = False`` simulates an outage: every
    read returns ``None`` and the verifier must deny with STATUS_UNKNOWN."""

    def __init__(self):
        self._subjects = {}
        self._mandates = {}
        self.available = True

    def set_subject(self, polity, subject, status):
        self._subjects[(polity, subject)] = status

    def set_mandate(self, mandate_id, status):
        self._mandates[mandate_id] = status

    def subject_status(self, polity, subject):
        if not self.available:
            return None
        return self._subjects.get((polity, subject))

    def mandate_status(self, mandate_id):
        if not self.available:
            return None
        return self._mandates.get(mandate_id)


class MemoryPolicyReader:
    """Test-only policy adapter: standing by ``(polity, subject, franchise)``."""

    def __init__(self):
        self._standing = {}

    def set_standing(self, standing):
        standing = parse_standing(standing)
        self._standing[(standing["polity"], standing["subject"], standing["franchise"])] = standing

    def standing(self, polity, subject, franchise):
        return self._standing.get((polity, subject, franchise))


class MemoryLedger:
    """Test-only use ledger with the same interface as
    :class:`keychain.store.KeyChainStore`'s mandate ledger.

    One lock makes each operation atomic; the SQLite store gets the same
    guarantee from a single conditional ``UPDATE`` and one transaction per
    effect.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._uses = {}
        self._effects = {}
        self._slots = set()

    def _entry(self, mandate_digest, max_uses):
        return self._uses.setdefault(
            mandate_digest, {"max_uses": max_uses, "used": 0, "reserved": 0}
        )

    def register_mandate(self, mandate_digest, max_uses=1):
        """Create the use row if it is missing; an existing row keeps its budget."""
        with self._lock:
            self._entry(mandate_digest, max_uses)

    def reserve_use(self, mandate_digest, max_uses=1):
        with self._lock:
            entry = self._entry(mandate_digest, max_uses)
            if entry["used"] + entry["reserved"] >= entry["max_uses"]:
                return False
            entry["reserved"] += 1
            return True

    def commit_use(self, mandate_digest):
        with self._lock:
            entry = self._uses[mandate_digest]
            if entry["reserved"] <= 0:
                raise ConflictError("nothing reserved", conflict_code="NOT_RESERVED")
            entry["reserved"] -= 1
            entry["used"] += 1

    def release_use(self, mandate_digest):
        with self._lock:
            entry = self._uses[mandate_digest]
            if entry["reserved"] <= 0:
                raise ConflictError("nothing reserved", conflict_code="NOT_RESERVED")
            entry["reserved"] -= 1

    def remaining_uses(self, mandate_digest):
        with self._lock:
            entry = self._uses.get(mandate_digest)
            if entry is None:
                return None
            return entry["max_uses"] - entry["used"] - entry["reserved"]

    def get_effect(self, request):
        with self._lock:
            effect = self._effects.get(request)
            return dict(effect) if effect else None

    def commit_effect(self, request, grant_id, slot_key, action_digest, effect_id,
                      accepted_at):
        with self._lock:
            if request in self._effects:
                raise ConflictError("request already consumed", conflict_code="REQUEST_CONSUMED")
            if slot_key in self._slots:
                raise ConflictError("slot already used", conflict_code="SLOT_CONSUMED")
            entry = self._entry(grant_id, 1)
            if entry["used"] + entry["reserved"] >= entry["max_uses"]:
                raise ConflictError("grant already consumed", conflict_code="GRANT_CONSUMED")
            entry["used"] += 1
            self._slots.add(slot_key)
            effect = {
                "request": request,
                "grant_id": grant_id,
                "slot_key": slot_key,
                "action_digest": action_digest,
                "effect_id": effect_id,
                "accepted_at": accepted_at,
            }
            self._effects[request] = effect
            return dict(effect)

    def count_effects(self):
        with self._lock:
            return len(self._effects)


class GrantSigner:
    """KeyChain's grant-issuing identity: an issuer name and its private key."""

    def __init__(self, issuer, private_key):
        self.issuer = issuer
        self.private_key = private_key

    @property
    def kid(self):
        return key_id_of(self.private_key.public_key())


class Context:
    """Everything a verifier needs, injected.

    ``audience`` is this verifier's own identity (the ``aud`` it accepts) and
    ``polities`` the polities it serves; anything else is WRONG_SCOPE.
    ``signer`` is only needed by :func:`authorize`; ``ledger`` by
    :func:`verify_grant` and :func:`consume`.
    """

    def __init__(self, clock, issuers, status, policy=None, audience=None,
                 polities=(), signer=None, ledger=None,
                 grant_ttl_seconds=DEFAULT_GRANT_TTL_SECONDS,
                 max_status_age_seconds=DEFAULT_MAX_STATUS_AGE_SECONDS):
        self.clock = clock
        self.issuers = issuers
        self.status = status
        self.policy = policy
        self.audience = audience
        self.polities = frozenset(polities)
        self.signer = signer
        self.ledger = ledger
        self.grant_ttl_seconds = grant_ttl_seconds
        self.max_status_age_seconds = max_status_age_seconds

    def now(self):
        return self.clock.now()


# -- verified values -----------------------------------------------------------


class VerifiedController:
    """A controller receipt KeyChain has verified against an action.

    Only :func:`verify_controller` constructs one; there is no parser for it,
    so it cannot arrive from the network.
    """

    __slots__ = (
        "subject", "polity", "aud", "request", "action_digest", "actor_kind",
        "receipt_id", "receipt_issuer", "credential_epoch", "receipt_expires_at",
        "action_expires_at",
    )

    def __init__(self, **fields):
        for name in self.__slots__:
            setattr(self, name, fields[name])


class IssuedGrant:
    """A grant KeyChain signed: the compact JWS and its claims."""

    __slots__ = ("jws", "payload")

    def __init__(self, jws, payload):
        self.jws = jws
        self.payload = payload

    @property
    def grant_id(self):
        return self.payload["grantId"]

    @property
    def expires_at(self):
        return self.payload["expiresAt"]


class VerifiedIntent:
    """A grant GovernChain has verified against an action and current status.

    Internal value: constructed only by :func:`verify_grant`.
    """

    __slots__ = (
        "subject", "polity", "aud", "request", "action", "action_digest",
        "actor_kind", "grant_id", "receipt_id", "grant_expires_at", "slot_key",
    )

    def __init__(self, **fields):
        for name in self.__slots__:
            setattr(self, name, fields[name])


class GrantedRead:
    __slots__ = ("agent", "principal", "polity", "resource", "mandate_id", "expires_at")

    def __init__(self, **fields):
        for name in self.__slots__:
            setattr(self, name, fields[name])


class Outcome:
    """What GovernChain returns to the private caller for a consumed request."""

    __slots__ = ("request", "effect_id", "action_digest", "accepted_at", "reason_code")

    def __init__(self, request, effect_id, action_digest, accepted_at,
                 reason_code=ACCEPTED):
        self.request = request
        self.effect_id = effect_id
        self.action_digest = action_digest
        self.accepted_at = accepted_at
        self.reason_code = reason_code

    def to_dict(self):
        return {
            "request": self.request,
            "effectId": self.effect_id,
            "actionDigest": self.action_digest,
            "acceptedAt": self.accepted_at,
            "reasonCode": self.reason_code,
        }


# -- issuing (reference implementations for the other parties) -----------------


def issue_controller_receipt(private_key, issuer, receipt_id, action, verified_at,
                             expires_at, credential_epoch, user_verified=True,
                             subject=None):
    """Sign a ControllerReceipt over ``action``: HumanKey's step, for fixtures."""
    action = parse_action(action)
    payload = {
        "profile": PROFILE,
        "issuer": issuer,
        "receiptId": receipt_id,
        "subject": subject if subject is not None else action.get("subject"),
        "polity": action["polity"],
        "request": action["request"],
        "actionDigest": action_digest(action),
        "aud": action["aud"],
        "verifiedAt": verified_at,
        "expiresAt": expires_at,
        "credentialEpoch": credential_epoch,
        "userVerified": user_verified,
    }
    _parse_receipt_payload(payload)
    return sign_compact(private_key, TYP_CONTROLLER_RECEIPT, payload)


def issue_read_mandate(private_key, issuer, mandate_id, principal, agent, polity, aud,
                       resources, issued_at, expires_at):
    """Sign a read-only mandate for ``agent`` over exact public resource ids."""
    payload = {
        "profile": PROFILE,
        "issuer": issuer,
        "mandateId": mandate_id,
        "principal": principal,
        "agent": agent,
        "polity": polity,
        "aud": aud,
        "action": ACTION_EXPLANATION_READ,
        "resources": list(resources),
        "depth": 0,
        "issuedAt": issued_at,
        "expiresAt": expires_at,
    }
    _parse_mandate_payload(payload)
    return sign_compact(private_key, TYP_READ_MANDATE, payload)


# -- shared checks -------------------------------------------------------------


def _parse_action_or_deny(action):
    try:
        return parse_action(action), None
    except ValidationError as exc:
        return None, Denial(INVALID_SCHEMA, str(exc))


def _check_action_window(action, now):
    if now >= action["expiresAt"]:
        return Denial(EXPIRED, "action expired at %d, now %d" % (action["expiresAt"], now))
    if now < action["issuedAt"]:
        return Denial(EXPIRED, "action is not valid before %d, now %d" % (action["issuedAt"], now))
    return None


def _check_scope(ctx, aud, polity):
    if ctx.audience is not None and aud != ctx.audience:
        return Denial(WRONG_SCOPE, "audience %r is not this verifier (%r)" % (aud, ctx.audience))
    if ctx.polities and polity not in ctx.polities:
        return Denial(WRONG_SCOPE, "polity %r is not served here" % (polity,))
    return None


def _open_record(token, typ, parse_payload, ctx):
    """Decode, type-check, resolve the issuer key and verify a signed record."""
    try:
        decoded = decode_compact(token, expected_typ=typ)
        payload = parse_payload(decoded.payload)
    except ValidationError as exc:
        return None, Denial(INVALID_SCHEMA, "%s: %s" % (typ, exc))
    public_key, denial = ctx.issuers.resolve(payload["issuer"], typ, decoded.kid)
    if denial is not None:
        return None, denial
    try:
        verify_compact(decoded, public_key)
    except (SignatureError, ValidationError) as exc:
        return None, Denial(INVALID_SCHEMA, "%s signature: %s" % (typ, exc))
    return payload, None


def _check_status_freshness(status, ctx, now):
    if status is None:
        return Denial(STATUS_UNKNOWN, "status store unavailable or subject unknown")
    if not _is_int(status.as_of) or now - status.as_of > ctx.max_status_age_seconds:
        return Denial(
            STATUS_UNKNOWN,
            "status evidence is %s s old, bound is %d s"
            % (now - status.as_of if _is_int(status.as_of) else "?", ctx.max_status_age_seconds),
        )
    return None


def _check_subject_status(status, ctx, now, credential_epoch=None, admission_epoch=None):
    denial = _check_status_freshness(status, ctx, now)
    if denial is not None:
        return denial
    if status.revoked:
        return Denial(REVOKED, "subject credential is revoked (recovered account)")
    if status.suspended:
        return Denial(REVOKED, "subject is suspended")
    if credential_epoch is not None and status.credential_epoch != credential_epoch:
        return Denial(
            REVOKED,
            "credentialEpoch %d is not current (%d)" % (credential_epoch, status.credential_epoch),
        )
    if admission_epoch is not None and status.admission_epoch != admission_epoch:
        return Denial(
            REVOKED,
            "admissionEpoch %d is not current (%d)" % (admission_epoch, status.admission_epoch),
        )
    return None


# -- the four verifier functions -----------------------------------------------


def verify_controller(action, receipt, ctx):
    """HumanKey -> KeyChain: check a ControllerReceipt against ``action``.

    Returns :class:`VerifiedController` or :class:`Denial`.
    """
    now = ctx.now()
    action, denial = _parse_action_or_deny(action)
    if denial is not None:
        return denial
    denial = _check_action_window(action, now) or _check_scope(ctx, action["aud"], action["polity"])
    if denial is not None:
        return denial
    if action["action"] != ACTION_BALLOT_CAST:
        return Denial(INVALID_SCHEMA, "a controller receipt only covers %s" % ACTION_BALLOT_CAST)

    payload, denial = _open_record(receipt, TYP_CONTROLLER_RECEIPT, _parse_receipt_payload, ctx)
    if denial is not None:
        return denial

    if payload["aud"] != action["aud"] or payload["polity"] != action["polity"]:
        return Denial(WRONG_SCOPE, "receipt aud/polity differ from the action")
    if payload["request"] != action["request"]:
        return Denial(BINDING_MISMATCH, "receipt is for request %r" % payload["request"])
    if payload["subject"] != action["subject"]:
        return Denial(BINDING_MISMATCH, "receipt subject differs from the action")
    if payload["actionDigest"] != action_digest(action):
        return Denial(BINDING_MISMATCH, "receipt actionDigest does not match the action")
    if payload["userVerified"] is not True:
        return Denial(HUMAN_REQUIRED, "receipt is not user-verified")
    if action["actorKind"] != ACTOR_HUMAN:
        return Denial(HUMAN_REQUIRED, "ballot.cast requires actorKind human")

    verified_at = payload["verifiedAt"]
    if not action["issuedAt"] <= verified_at < action["expiresAt"]:
        return Denial(EXPIRED, "receipt verifiedAt %d is outside the action window" % verified_at)
    if verified_at > now:
        return Denial(EXPIRED, "receipt verifiedAt %d is in the future" % verified_at)
    if payload["expiresAt"] > action["expiresAt"]:
        return Denial(EXPIRED, "receipt outlives the action")
    if now >= payload["expiresAt"]:
        return Denial(EXPIRED, "receipt expired at %d, now %d" % (payload["expiresAt"], now))

    status = ctx.status.subject_status(action["polity"], action["subject"])
    denial = _check_subject_status(status, ctx, now, credential_epoch=payload["credentialEpoch"])
    if denial is not None:
        return denial

    return VerifiedController(
        subject=payload["subject"],
        polity=payload["polity"],
        aud=payload["aud"],
        request=payload["request"],
        action_digest=payload["actionDigest"],
        actor_kind=action["actorKind"],
        receipt_id=payload["receiptId"],
        receipt_issuer=payload["issuer"],
        credential_epoch=payload["credentialEpoch"],
        receipt_expires_at=payload["expiresAt"],
        action_expires_at=action["expiresAt"],
    )


def authorize(action, controller, standing, ctx):
    """KeyChain: turn a verified controller plus standing into a signed Grant.

    ``standing`` may be a Standing record or ``None`` to read it from
    ``ctx.policy``. The grant expires at the earliest of the action expiry, the
    receipt expiry and ``now + ctx.grant_ttl_seconds``; no parent is extended.
    Returns :class:`IssuedGrant` or :class:`Denial`.
    """
    if not isinstance(controller, VerifiedController):
        raise TypeError("authorize needs the VerifiedController from verify_controller")
    if ctx.signer is None:
        raise ValidationError("context has no grant signer")
    now = ctx.now()
    action, denial = _parse_action_or_deny(action)
    if denial is not None:
        return denial
    denial = _check_action_window(action, now) or _check_scope(ctx, action["aud"], action["polity"])
    if denial is not None:
        return denial
    if action["action"] != ACTION_BALLOT_CAST:
        return Denial(INVALID_SCHEMA, "grants cover %s only" % ACTION_BALLOT_CAST)
    if action["actorKind"] != ACTOR_HUMAN or controller.actor_kind != ACTOR_HUMAN:
        return Denial(HUMAN_REQUIRED, "ballot.cast requires a human actor")
    if (
        controller.request != action["request"]
        or controller.subject != action["subject"]
        or controller.action_digest != action_digest(action)
    ):
        return Denial(BINDING_MISMATCH, "controller was verified for a different action")
    if controller.aud != action["aud"] or controller.polity != action["polity"]:
        return Denial(WRONG_SCOPE, "controller scope differs from the action")

    if standing is None:
        if ctx.policy is None:
            return Denial(STATUS_UNKNOWN, "no policy adapter configured")
        standing = ctx.policy.standing(action["polity"], action["subject"], action["franchise"])
        if standing is None:
            return Denial(STATUS_UNKNOWN, "no standing on record for the frozen franchise")
    try:
        standing = parse_standing(standing)
    except ValidationError as exc:
        return Denial(INVALID_SCHEMA, "standing: %s" % exc)
    if standing["polity"] != action["polity"] or standing["subject"] != action["subject"]:
        return Denial(BINDING_MISMATCH, "standing is for another subject or polity")
    if standing["franchise"] != action["franchise"]:
        return Denial(BINDING_MISMATCH, "standing is against franchise %r, action froze %r"
                      % (standing["franchise"], action["franchise"]))
    if standing["active"] is not True:
        return Denial(REVOKED, "member is not active in the frozen franchise")

    status = ctx.status.subject_status(action["polity"], action["subject"])
    denial = _check_subject_status(
        status, ctx, now,
        credential_epoch=controller.credential_epoch,
        admission_epoch=standing["admissionEpoch"],
    )
    if denial is not None:
        return denial

    expires_at = min(
        action["expiresAt"],
        controller.receipt_expires_at,
        now + ctx.grant_ttl_seconds,
    )
    if expires_at <= now:
        return Denial(EXPIRED, "no grant lifetime remains")
    payload = {
        "profile": PROFILE,
        "issuer": ctx.signer.issuer,
        "grantId": str(uuid.uuid4()),
        "receiptId": controller.receipt_id,
        "subject": controller.subject,
        "actorKind": ACTOR_HUMAN,
        "polity": controller.polity,
        "request": controller.request,
        "actionDigest": controller.action_digest,
        "aud": controller.aud,
        "issuedAt": now,
        "expiresAt": expires_at,
        "credentialEpoch": controller.credential_epoch,
        "admissionEpoch": standing["admissionEpoch"],
    }
    _parse_grant_payload(payload)
    if ctx.ledger is not None:
        # Record the grant id (its jti) with a budget of one effect.
        ctx.ledger.register_mandate(payload["grantId"], max_uses=1)
    return IssuedGrant(sign_compact(ctx.signer.private_key, TYP_GRANT, payload), payload)


def _verify_grant_core(action, grant, status, ctx):
    now = ctx.now()
    action, denial = _parse_action_or_deny(action)
    if denial is not None:
        return None, None, denial
    denial = _check_action_window(action, now) or _check_scope(ctx, action["aud"], action["polity"])
    if denial is not None:
        return None, None, denial
    if action["action"] != ACTION_BALLOT_CAST:
        return None, None, Denial(INVALID_SCHEMA, "grants cover %s only" % ACTION_BALLOT_CAST)
    if action["actorKind"] != ACTOR_HUMAN:
        return None, None, Denial(HUMAN_REQUIRED, "ballot.cast requires actorKind human")

    payload, denial = _open_record(grant, TYP_GRANT, _parse_grant_payload, ctx)
    if denial is not None:
        return None, None, denial
    if payload["aud"] != action["aud"] or payload["polity"] != action["polity"]:
        return None, None, Denial(WRONG_SCOPE, "grant aud/polity differ from the action")
    if payload["request"] != action["request"] or payload["subject"] != action["subject"]:
        return None, None, Denial(BINDING_MISMATCH, "grant is bound to another request or subject")
    if payload["actionDigest"] != action_digest(action):
        return None, None, Denial(BINDING_MISMATCH, "grant actionDigest does not match the action")
    if payload["actorKind"] != ACTOR_HUMAN:
        return None, None, Denial(HUMAN_REQUIRED, "grant actorKind is not human")
    if payload["expiresAt"] > action["expiresAt"]:
        return None, None, Denial(EXPIRED, "grant outlives the action")
    if now >= payload["expiresAt"]:
        return None, None, Denial(EXPIRED, "grant expired at %d, now %d" % (payload["expiresAt"], now))
    if payload["issuedAt"] > now:
        return None, None, Denial(EXPIRED, "grant issuedAt %d is in the future" % payload["issuedAt"])

    denial = _check_subject_status(
        status, ctx, now,
        credential_epoch=payload["credentialEpoch"],
        admission_epoch=payload["admissionEpoch"],
    )
    if denial is not None:
        return None, None, denial
    if not isinstance(status.eligibility_slot, str) or not status.eligibility_slot:
        return None, None, Denial(STATUS_UNKNOWN, "status carries no eligibility slot")

    intent = VerifiedIntent(
        subject=payload["subject"],
        polity=payload["polity"],
        aud=payload["aud"],
        request=payload["request"],
        action=action,
        action_digest=payload["actionDigest"],
        actor_kind=payload["actorKind"],
        grant_id=payload["grantId"],
        receipt_id=payload["receiptId"],
        grant_expires_at=payload["expiresAt"],
        slot_key=slot_key(payload["polity"], action["motion"], status.eligibility_slot),
    )
    return intent, payload, None


def slot_key(polity, motion, eligibility_slot):
    """The uniqueness key for one vote: ``(polity, motion revision, slot)``."""
    return "%s|%s|%s" % (polity, motion, eligibility_slot)


def verify_grant(action, grant, status, ctx):
    """KeyChain -> GovernChain: check a Grant against ``action`` and ``status``.

    ``status`` is the consumer's current :class:`SubjectStatus` (``None`` when
    the status store is unavailable, which denies). A grant already spent in
    ``ctx.ledger`` is ALREADY_CAST. Returns :class:`VerifiedIntent` or
    :class:`Denial`; it writes nothing.
    """
    intent, _payload, denial = _verify_grant_core(action, grant, status, ctx)
    if denial is not None:
        return denial
    if ctx.ledger is not None:
        remaining = ctx.ledger.remaining_uses(intent.grant_id)
        if remaining is not None and remaining <= 0:
            return Denial(ALREADY_CAST, "grant %s has already been spent" % intent.grant_id)
    return intent


def consume(action, grant, status, ctx):
    """GovernChain: record exactly one effect for a verified grant.

    Replaying the same accepted request with the same grant and action returns
    the original :class:`Outcome` (one effect). The same request with different
    contents is BINDING_MISMATCH. A second grant for the same
    ``(polity, motion, slot)`` is ALREADY_CAST. Nothing is written on any
    denial, and the request, grant and slot are reserved in one ledger
    transaction with the effect.
    """
    if ctx.ledger is None:
        raise ValidationError("consume needs a ledger in the context")
    intent, _payload, denial = _verify_grant_core(action, grant, status, ctx)
    if denial is not None:
        return denial
    existing = _existing_outcome(intent, ctx)
    if existing is not None:
        return existing
    try:
        effect = ctx.ledger.commit_effect(
            intent.request, intent.grant_id, intent.slot_key, intent.action_digest,
            str(uuid.uuid4()), ctx.now(),
        )
    except ConflictError as exc:
        # Lost a race, or a replay arrived after the first read: if this very
        # request has been recorded with identical contents, that is the
        # original outcome; anything else is a second effect and is refused.
        existing = _existing_outcome(intent, ctx)
        if existing is not None:
            return existing
        return Denial(ALREADY_CAST, exc.message)
    return Outcome(effect["request"], effect["effect_id"], effect["action_digest"],
                   effect["accepted_at"])


def _existing_outcome(intent, ctx):
    """The recorded outcome for ``intent.request``: ``None`` when there is none,
    the original :class:`Outcome` when the contents match, otherwise a
    BINDING_MISMATCH denial (a consumed request with different contents)."""
    existing = ctx.ledger.get_effect(intent.request)
    if existing is None:
        return None
    if (
        existing["grant_id"] == intent.grant_id
        and existing["action_digest"] == intent.action_digest
        and existing["slot_key"] == intent.slot_key
    ):
        return Outcome(
            existing["request"], existing["effect_id"], existing["action_digest"],
            existing["accepted_at"],
        )
    return Denial(
        BINDING_MISMATCH, "request %r was consumed with different contents" % intent.request
    )


def authorize_read(actor, mandate, resource, ctx):
    """agent -> GovernChain: may ``actor`` read ``resource`` under ``mandate``?

    ``actor`` is ``{"actorKind": "agent", "agent": <id>}``. The mandate must
    name the exact resource id; it is never widened to a write, and a revoked
    or unknown mandate status denies. Returns :class:`GrantedRead` or
    :class:`Denial`.
    """
    now = ctx.now()
    if (
        not isinstance(actor, dict)
        or set(actor) != {"actorKind", "agent"}
        or actor["actorKind"] != ACTOR_AGENT
        or not isinstance(actor["agent"], str)
        or not _IDENTIFIER_RE.match(actor["agent"])
    ):
        return Denial(INVALID_SCHEMA, "actor must be {actorKind: agent, agent: <id>}")
    if not isinstance(resource, str) or not _IDENTIFIER_RE.match(resource):
        return Denial(INVALID_SCHEMA, "resource must be a printable ASCII identifier")

    payload, denial = _open_record(mandate, TYP_READ_MANDATE, _parse_mandate_payload, ctx)
    if denial is not None:
        return denial
    denial = _check_scope(ctx, payload["aud"], payload["polity"])
    if denial is not None:
        return denial
    if payload["agent"] != actor["agent"]:
        return Denial(BINDING_MISMATCH, "mandate is for agent %r" % payload["agent"])
    if resource not in payload["resources"]:
        return Denial(WRONG_SCOPE, "resource %r is not in the mandate" % resource)
    if now >= payload["expiresAt"]:
        return Denial(EXPIRED, "mandate expired at %d, now %d" % (payload["expiresAt"], now))
    if payload["issuedAt"] > now:
        return Denial(EXPIRED, "mandate issuedAt %d is in the future" % payload["issuedAt"])

    status = ctx.status.mandate_status(payload["mandateId"])
    denial = _check_status_freshness(status, ctx, now)
    if denial is not None:
        return denial
    if status.revoked:
        return Denial(REVOKED, "mandate %s is revoked" % payload["mandateId"])

    return GrantedRead(
        agent=payload["agent"],
        principal=payload["principal"],
        polity=payload["polity"],
        resource=resource,
        mandate_id=payload["mandateId"],
        expires_at=payload["expiresAt"],
    )
