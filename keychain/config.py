"""Runtime configuration, read from the environment.

Every knob has a default that produces a working local instance except
``KEYCHAIN_MASTER_KEY``: holding trust-root private keys unsealed is a decision
an operator has to make explicitly (see :func:`keychain.keys.key_wrapper_from_env`).
"""

import os

from . import identity
from .errors import ConfigurationError

DEFAULT_DB_PATH = "keychain.db"
DEFAULT_PORT = 8102
DEFAULT_ROOT_NAME = "local-dev-root"
DEFAULT_TOKEN_TTL_SECONDS = 3600
DEFAULT_MAX_TOKEN_TTL_SECONDS = 7 * 24 * 3600
DEFAULT_AGENT_CERT_TTL_SECONDS = 90 * 24 * 3600
DEFAULT_ROOT_CERT_TTL_SECONDS = 5 * 365 * 24 * 3600

DEFAULT_CIVIC_ISSUER = "keychain"
DEFAULT_CIVIC_GRANT_TTL_SECONDS = 60
DEFAULT_CIVIC_MAX_STATUS_AGE_SECONDS = 60

ISSUER_AUTO = "auto"
ISSUER_ROOT = "root"
ISSUER_PARENT = "parent"
ISSUER_MODES = (ISSUER_AUTO, ISSUER_ROOT, ISSUER_PARENT)


def _bool(env, name, default=False):
    raw = env.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _int(env, name, default):
    raw = env.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return int(str(raw).strip())
    except ValueError as exc:
        raise ConfigurationError("%s must be an integer" % name) from exc


def _optional_int(env, name):
    raw = env.get(name)
    if raw is None or str(raw).strip() == "":
        return None
    return _int(env, name, 0)


class KeyChainConfig:
    """Resolved configuration for a KeyChain instance."""

    def __init__(
        self,
        db_path=DEFAULT_DB_PATH,
        api_token="",
        port=DEFAULT_PORT,
        uuid_mode=identity.UUID_MODE_RANDOM,
        default_audience=("iac-bus",),
        token_ttl_seconds=DEFAULT_TOKEN_TTL_SECONDS,
        max_token_ttl_seconds=DEFAULT_MAX_TOKEN_TTL_SECONDS,
        agent_cert_ttl_seconds=DEFAULT_AGENT_CERT_TTL_SECONDS,
        root_cert_ttl_seconds=DEFAULT_ROOT_CERT_TTL_SECONDS,
        auto_bootstrap_root=False,
        default_root_name=DEFAULT_ROOT_NAME,
        issuer_mode=ISSUER_AUTO,
        log_level="INFO",
        allow_anonymous=False,
        civic_audience=None,
        civic_polities=(),
        civic_issuer=DEFAULT_CIVIC_ISSUER,
        civic_issuers_path="",
        humankey_status_url="",
        civic_grant_ttl_seconds=DEFAULT_CIVIC_GRANT_TTL_SECONDS,
        civic_max_status_age_seconds=DEFAULT_CIVIC_MAX_STATUS_AGE_SECONDS,
        lab_clock=False,
        civic_clock_override=None,
    ):
        if uuid_mode not in identity.UUID_MODES:
            raise ConfigurationError(
                "uuid mode must be one of %s" % ", ".join(identity.UUID_MODES)
            )
        if issuer_mode not in ISSUER_MODES:
            raise ConfigurationError(
                "issuer mode must be one of %s" % ", ".join(ISSUER_MODES)
            )
        self.db_path = db_path
        self.api_token = api_token
        self.port = port
        self.uuid_mode = uuid_mode
        self.default_audience = tuple(default_audience or ())
        self.token_ttl_seconds = token_ttl_seconds
        self.max_token_ttl_seconds = max_token_ttl_seconds
        self.agent_cert_ttl_seconds = agent_cert_ttl_seconds
        self.root_cert_ttl_seconds = root_cert_ttl_seconds
        self.auto_bootstrap_root = auto_bootstrap_root
        self.default_root_name = default_root_name
        self.issuer_mode = issuer_mode
        self.log_level = log_level
        self.allow_anonymous = bool(allow_anonymous)
        # civic-lab/0.1 HTTP adapter (docs/CIVIC-LAB-ADAPTER.md).
        self.civic_audience = civic_audience or None
        self.civic_polities = tuple(civic_polities or ())
        self.civic_issuer = civic_issuer or DEFAULT_CIVIC_ISSUER
        self.civic_issuers_path = civic_issuers_path or ""
        self.humankey_status_url = humankey_status_url or ""
        self.civic_grant_ttl_seconds = civic_grant_ttl_seconds
        self.civic_max_status_age_seconds = civic_max_status_age_seconds
        self.lab_clock = bool(lab_clock)
        if civic_clock_override is not None and (
            isinstance(civic_clock_override, bool) or not isinstance(civic_clock_override, int)
            or civic_clock_override < 0
        ):
            raise ConfigurationError(
                "KEYCHAIN_CIVIC_CLOCK_OVERRIDE must be a non-negative integer of Unix seconds"
            )
        if civic_clock_override is not None and not self.lab_clock:
            # A pinned clock makes every expiry check answer whatever the
            # operator wants; it exists for the fixture and is refused unless
            # the deployment says in writing that it is a lab.
            raise ConfigurationError(
                "KEYCHAIN_CIVIC_CLOCK_OVERRIDE is set but KEYCHAIN_LAB_CLOCK is not. A "
                "pinned civic clock is only honoured when KEYCHAIN_LAB_CLOCK=1 marks "
                "this instance as a lab; unset the override to run on real time."
            )
        self.civic_clock_override = civic_clock_override

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        audience = env.get("KEYCHAIN_DEFAULT_AUDIENCE", "iac-bus")
        return cls(
            db_path=env.get("KEYCHAIN_DB_PATH", DEFAULT_DB_PATH),
            api_token=env.get("KEYCHAIN_API_TOKEN", ""),
            port=_int(env, "KEYCHAIN_PORT", DEFAULT_PORT),
            uuid_mode=env.get("KEYCHAIN_UUID_MODE", identity.UUID_MODE_RANDOM).strip()
            or identity.UUID_MODE_RANDOM,
            default_audience=tuple(
                entry.strip() for entry in audience.split(",") if entry.strip()
            ),
            token_ttl_seconds=_int(
                env, "KEYCHAIN_TOKEN_TTL_SECONDS", DEFAULT_TOKEN_TTL_SECONDS
            ),
            max_token_ttl_seconds=_int(
                env, "KEYCHAIN_MAX_TOKEN_TTL_SECONDS", DEFAULT_MAX_TOKEN_TTL_SECONDS
            ),
            agent_cert_ttl_seconds=_optional_int(env, "KEYCHAIN_AGENT_CERT_TTL_SECONDS")
            if env.get("KEYCHAIN_AGENT_CERT_TTL_SECONDS")
            else DEFAULT_AGENT_CERT_TTL_SECONDS,
            root_cert_ttl_seconds=_int(
                env, "KEYCHAIN_ROOT_CERT_TTL_SECONDS", DEFAULT_ROOT_CERT_TTL_SECONDS
            ),
            auto_bootstrap_root=_bool(env, "KEYCHAIN_AUTO_BOOTSTRAP_ROOT", False),
            default_root_name=env.get("KEYCHAIN_ROOT_NAME", DEFAULT_ROOT_NAME),
            issuer_mode=env.get("KEYCHAIN_ISSUER_MODE", ISSUER_AUTO).strip()
            or ISSUER_AUTO,
            log_level=env.get("KEYCHAIN_LOG_LEVEL", "INFO").upper(),
            allow_anonymous=_bool(env, "KEYCHAIN_ALLOW_ANONYMOUS", False),
            civic_audience=(env.get("KEYCHAIN_CIVIC_AUDIENCE") or "").strip() or None,
            civic_polities=tuple(
                entry.strip()
                for entry in (env.get("KEYCHAIN_CIVIC_POLITIES") or "").split(",")
                if entry.strip()
            ),
            civic_issuer=(env.get("KEYCHAIN_CIVIC_ISSUER") or "").strip()
            or DEFAULT_CIVIC_ISSUER,
            civic_issuers_path=(env.get("KEYCHAIN_CIVIC_ISSUERS") or "").strip(),
            humankey_status_url=(env.get("KEYCHAIN_HUMANKEY_STATUS_URL") or "").strip(),
            civic_grant_ttl_seconds=_int(
                env, "KEYCHAIN_CIVIC_GRANT_TTL_SECONDS", DEFAULT_CIVIC_GRANT_TTL_SECONDS
            ),
            civic_max_status_age_seconds=_int(
                env, "KEYCHAIN_CIVIC_MAX_STATUS_AGE_SECONDS",
                DEFAULT_CIVIC_MAX_STATUS_AGE_SECONDS,
            ),
            lab_clock=_bool(env, "KEYCHAIN_LAB_CLOCK", False),
            civic_clock_override=_optional_int(env, "KEYCHAIN_CIVIC_CLOCK_OVERRIDE"),
        )

    def to_dict(self):
        """Non-secret view of the configuration, safe to expose on ``/health``."""
        return {
            "db_path": self.db_path,
            "port": self.port,
            "uuid_mode": self.uuid_mode,
            "default_audience": list(self.default_audience),
            "token_ttl_seconds": self.token_ttl_seconds,
            "max_token_ttl_seconds": self.max_token_ttl_seconds,
            "agent_cert_ttl_seconds": self.agent_cert_ttl_seconds,
            "root_cert_ttl_seconds": self.root_cert_ttl_seconds,
            "auto_bootstrap_root": self.auto_bootstrap_root,
            "issuer_mode": self.issuer_mode,
            "auth_required": bool(self.api_token),
            "anonymous_allowed": self.allow_anonymous,
            "civic_audience": self.civic_audience,
            "civic_polities": list(self.civic_polities),
            "civic_issuer": self.civic_issuer,
            "civic_status_source": "http" if self.humankey_status_url else "store",
            "humankey_status_url": self.humankey_status_url or None,
            "civic_grant_ttl_seconds": self.civic_grant_ttl_seconds,
            "civic_max_status_age_seconds": self.civic_max_status_age_seconds,
            "lab_clock": self.lab_clock,
            "civic_clock_override": self.civic_clock_override,
        }
