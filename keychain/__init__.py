"""KeyChain Network: agent identity minting with a verifiable chain of trust.

KeyChain mints agent identities that are wire-compatible with the IAC-Bus ACP v2
identity model (`agent_uuid` + `agent:<brand>.<repo-locale>.<ordinal-path>`) and
binds each identity to an Ed25519 key pair certified by its parent, up to a
human-held trust root.

The package has no dependency on the surrounding repository, so a relying party
can vendor the modules it needs for verification -- ``certificates``, ``tokens``,
``capabilities``, ``identity``, ``keys``, ``canonical``, ``errors``, ``protocol``
-- without taking the service, the store or the CLI. ``patronus`` (signed
Patronus records in the shared contracts format), ``jws``, ``civic_lab`` (the
civic-lab/0.1 verifier) and ``revocation`` (signed revocation snapshots) are
vendorable the same way. ``keychain.verify`` re-exports the verifier entry
points (``verify_grant``, ``verify_record``, ``verify_revocation_snapshot``,
``load_issuer_descriptor``) as the one import a relying party needs, and
``pyproject.toml`` packages the library with ``cryptography`` as its only
dependency. ``civic_adapters``, ``store``, ``service`` and ``config`` are the
service side and are not part of the vendorable subset.
"""

from .protocol import PROTOCOL_VERSION

__all__ = ["PROTOCOL_VERSION"]
