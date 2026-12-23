"""Production-shaped dependencies for the civic-lab/0.1 HTTP adapter.

:mod:`keychain.civic_lab` ships in-memory test fixtures for its injected
dependencies. This module supplies the versions the HTTP service uses:

* :class:`StoreIssuerRegistry`: trusted external keys persisted in the
  ``civic_issuers`` table of :class:`keychain.store.KeyChainStore`, plus
  KeyChain's own grant key pinned in memory. Same ``lookup``/``resolve``
  contract as :class:`keychain.civic_lab.TrustedIssuerRegistry`.
* :class:`StoreStatusReader`: the lab status store, ``civic_subject_status``
  and ``civic_mandate_status``, written by the operator routes.
* :class:`HttpStatusReader`: reads the same two facts from a configured
  HumanKey status URL (``KEYCHAIN_HUMANKEY_STATUS_URL``). Any failure, from a
  refused connection to an unexpected field, reads as "unknown", which the
  verifier turns into STATUS_UNKNOWN and never into a write.

KeyChain is not the source of truth for subject status or standing; these
readers only move the evidence to the verifier with the second it was
attested, so the freshness bound in the verifier still applies.
"""

import json
import logging
import urllib.error
import urllib.parse
import urllib.request

from . import keys
from .civic_lab import (
    INVALID_SCHEMA,
    REVOKED,
    TYP_GRANT,
    Denial,
    IssuerDescriptor,
    MandateStatus,
    SubjectStatus,
    load_issuer_descriptor,
)
from .errors import ValidationError
from .jws import key_id_of

logger = logging.getLogger("keychain.civic")

DEFAULT_HTTP_TIMEOUT_SECONDS = 3.0

_SUBJECT_STATUS_KEYS = frozenset(
    {"polity", "subject", "credentialEpoch", "admissionEpoch", "eligibilitySlot",
     "revoked", "suspended", "asOf"}
)
_MANDATE_STATUS_KEYS = frozenset({"mandateId", "revoked", "asOf"})


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


class StoreIssuerRegistry:
    """Trusted issuer keys backed by SQLite, with KeyChain's own key pinned.

    External keys arrive as issuer descriptors through :meth:`add_descriptor`
    and are retired by ``kid`` through :meth:`retire_key`; both persist. The
    grant key KeyChain signs with is :meth:`pin`-ned in memory from the trust
    root at context build time, so the registry that verifies a grant for
    ``/civic/consume`` resolves it without an operator ever registering
    KeyChain as an issuer of itself. Operators cannot register a key for
    ``civic-lab/Grant+jws``: KeyChain issues grants, it does not trust other
    grant issuers.
    """

    def __init__(self, store):
        self.store = store
        self._pinned = {}

    def pin(self, issuer, typ, public_key):
        """Trust ``public_key`` for ``(issuer, typ)`` in memory only."""
        kid = key_id_of(public_key)
        self._pinned[(issuer, typ, kid)] = public_key
        return kid

    def add_descriptor(self, descriptor):
        """Persist a trusted external key; returns the stored row."""
        if not isinstance(descriptor, IssuerDescriptor):
            descriptor = load_issuer_descriptor(descriptor)
        if descriptor.typ == TYP_GRANT:
            raise ValidationError(
                "KeyChain issues %s records itself and does not trust external grant keys"
                % TYP_GRANT
            )
        return self.store.insert_civic_issuer(
            descriptor.issuer, descriptor.typ, descriptor.kid, descriptor.public_jwk
        )

    def retire_key(self, kid):
        """Retire every entry for ``kid``; raises NotFoundError when unknown."""
        return self.store.retire_civic_issuer_key(kid)

    def list(self, include_retired=True):
        return self.store.list_civic_issuers(include_retired=include_retired)

    def lookup(self, issuer, typ, kid):
        """``{"key", "retired"}`` or ``None``, like the in-memory registry."""
        pinned = self._pinned.get((issuer, typ, kid))
        if pinned is not None:
            return {"key": pinned, "retired": False}
        row = self.store.get_civic_issuer(issuer, typ, kid)
        if row is None:
            return None
        try:
            public_key = keys.load_public_jwk(row["public_jwk"])
        except ValidationError:
            logger.error("stored civic issuer key %s for %s is unreadable", kid, issuer)
            return None
        if key_id_of(public_key) != kid:
            logger.error("stored civic issuer key %s for %s has another thumbprint", kid, issuer)
            return None
        return {"key": public_key, "retired": row["retired"]}

    def resolve(self, issuer, typ, kid):
        entry = self.lookup(issuer, typ, kid)
        if entry is None:
            return None, Denial(
                INVALID_SCHEMA, "no trusted %s key %s for issuer %s" % (typ, kid, issuer)
            )
        if entry["retired"]:
            return None, Denial(REVOKED, "issuer key %s is retired" % kid)
        return entry["key"], None


class StoreStatusReader:
    """Subject and mandate status from the lab tables in the SQLite store."""

    source = "store"

    def __init__(self, store):
        self.store = store

    def subject_status(self, polity, subject):
        row = self.store.get_civic_subject_status(polity, subject)
        if row is None:
            return None
        return SubjectStatus(
            credential_epoch=row["credential_epoch"],
            admission_epoch=row["admission_epoch"],
            eligibility_slot=row["eligibility_slot"],
            as_of=row["as_of"],
            revoked=row["revoked"],
            suspended=row["suspended"],
        )

    def mandate_status(self, mandate_id):
        row = self.store.get_civic_mandate_status(mandate_id)
        if row is None:
            return None
        return MandateStatus(as_of=row["as_of"], revoked=row["revoked"])


def _default_fetch(url, timeout):
    """``(status_code, body_bytes)`` for a GET, raising on transport failure."""
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def parse_subject_status_document(document, polity, subject):
    """Strictly parse the status service's subject document.

    ``{polity, subject, credentialEpoch, admissionEpoch, eligibilitySlot,
    revoked, suspended, asOf}``, all required, no extras, echoing the
    requested ``polity`` and ``subject``. Raises :class:`ValidationError`.
    """
    if not isinstance(document, dict) or set(document) != _SUBJECT_STATUS_KEYS:
        raise ValidationError(
            "subject status must have exactly: %s" % ", ".join(sorted(_SUBJECT_STATUS_KEYS))
        )
    if document["polity"] != polity or document["subject"] != subject:
        raise ValidationError("subject status is for another polity or subject")
    for key in ("credentialEpoch", "admissionEpoch", "asOf"):
        if not _is_int(document[key]) or document[key] < 0:
            raise ValidationError("%s must be a non-negative integer" % key)
    if not isinstance(document["eligibilitySlot"], str) or not document["eligibilitySlot"]:
        raise ValidationError("eligibilitySlot must be a non-empty string")
    for key in ("revoked", "suspended"):
        if not isinstance(document[key], bool):
            raise ValidationError("%s must be a boolean" % key)
    return SubjectStatus(
        credential_epoch=document["credentialEpoch"],
        admission_epoch=document["admissionEpoch"],
        eligibility_slot=document["eligibilitySlot"],
        as_of=document["asOf"],
        revoked=document["revoked"],
        suspended=document["suspended"],
    )


def parse_mandate_status_document(document, mandate_id):
    """``{mandateId, revoked, asOf}``, all required, no extras."""
    if not isinstance(document, dict) or set(document) != _MANDATE_STATUS_KEYS:
        raise ValidationError(
            "mandate status must have exactly: %s" % ", ".join(sorted(_MANDATE_STATUS_KEYS))
        )
    if document["mandateId"] != mandate_id:
        raise ValidationError("mandate status is for another mandate")
    if not isinstance(document["revoked"], bool):
        raise ValidationError("revoked must be a boolean")
    if not _is_int(document["asOf"]) or document["asOf"] < 0:
        raise ValidationError("asOf must be a non-negative integer")
    return MandateStatus(as_of=document["asOf"], revoked=document["revoked"])


class HttpStatusReader:
    """Subject and mandate status from a HumanKey status service.

    Request shape (``base_url`` is ``KEYCHAIN_HUMANKEY_STATUS_URL`` without a
    trailing slash; path segments are percent-encoded)::

        GET {base_url}/subjects/{polity}/{subject}   Accept: application/json
        GET {base_url}/mandates/{mandateId}

    Response shape: ``200`` with the documents
    :func:`parse_subject_status_document` and
    :func:`parse_mandate_status_document` accept, where ``asOf`` is the Unix
    second the service last attested the state; ``404`` for an unknown
    subject or mandate. Any other status, a transport error, a timeout or a
    document that does not parse exactly is reported as ``None``, which the
    verifier maps to STATUS_UNKNOWN with no write. ``fetch(url, timeout)`` is
    injectable for tests and must return ``(status_code, body_bytes)``.

    A remote read is not atomic with the local commit; the profile accepts
    that only for the lab, and the SQLite reader is the default.
    """

    source = "http"

    def __init__(self, base_url, timeout=DEFAULT_HTTP_TIMEOUT_SECONDS, fetch=None):
        if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
            raise ValidationError("status URL must start with http:// or https://")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._fetch = fetch or _default_fetch

    def _get(self, path):
        url = self.base_url + path
        try:
            status, body = self._fetch(url, self.timeout)
        except Exception as exc:  # transport failures of every kind read as unknown
            logger.warning("status service unreachable at %s: %s", url, exc)
            return None
        if status == 404:
            return None
        if status != 200:
            logger.warning("status service returned %s for %s", status, url)
            return None
        try:
            return json.loads(body.decode("utf-8") if isinstance(body, bytes) else body)
        except (ValueError, UnicodeDecodeError) as exc:
            logger.warning("status service returned unreadable JSON for %s: %s", url, exc)
            return None

    def subject_status(self, polity, subject):
        document = self._get(
            "/subjects/%s/%s"
            % (urllib.parse.quote(polity, safe=""), urllib.parse.quote(subject, safe=""))
        )
        if document is None:
            return None
        try:
            return parse_subject_status_document(document, polity, subject)
        except ValidationError as exc:
            logger.warning("status service subject document refused: %s", exc)
            return None

    def mandate_status(self, mandate_id):
        document = self._get("/mandates/%s" % urllib.parse.quote(mandate_id, safe=""))
        if document is None:
            return None
        try:
            return parse_mandate_status_document(document, mandate_id)
        except ValidationError as exc:
            logger.warning("status service mandate document refused: %s", exc)
            return None
