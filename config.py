import os
from pathlib import Path
from dotenv import load_dotenv


# Load environment from a configurable file (defaults to '1.env')
# Try several locations to avoid CWD-related issues.
BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = os.getenv("ENV_FILE", "1.env")

_candidate_env_paths = []
if ENV_FILE:
    p = Path(ENV_FILE)
    if p.is_absolute():
        _candidate_env_paths.append(p)
    else:
        _candidate_env_paths.append(BASE_DIR / ENV_FILE)
        _candidate_env_paths.append(Path.cwd() / ENV_FILE)

# Also consider a conventional '.env' alongside the app as a fallback.
_candidate_env_paths.append(BASE_DIR / ".env")

# Deduplicate while preserving order
_seen = set()
_dedup_candidates = []
for c in _candidate_env_paths:
    s = str(c)
    if s not in _seen:
        _seen.add(s)
        _dedup_candidates.append(c)

_loaded_env_paths = []
for path in _dedup_candidates:
    try:
        if path.exists():
            if load_dotenv(dotenv_path=path, override=False):
                _loaded_env_paths.append(str(path))
    except Exception:
        # Ignore parsing errors here; validation will raise a clearer message later.
        pass


def _get_bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return str(val).strip().lower() in {"1", "true", "yes", "y", "on"}


class Settings:
    def __init__(self) -> None:
        # Users data source: 'ad' (LDAP). A 'local' backend is intentionally disabled by default.
        self.USER_SOURCE = os.getenv("USER_SOURCE", "ad").strip().lower()

        # Certificate source: 'ldap' (AD computer userCertificate)
        self.CERT_SOURCE = os.getenv("CERT_SOURCE", "ldap").strip().lower()

        # Default local group to add new users into (when creating)
        self.DEFAULT_NEW_USER_GROUP = os.getenv("DEFAULT_NEW_USER_GROUP", "Users")

        # Flask secret key for sessions and flashes (do NOT log or expose)
        self.SECRET_KEY = os.getenv("SECRET_KEY")

        # LDAP (for Active Directory via ldap3)
        self.LDAP_HOST = os.getenv("LDAP_HOST")
        self.LDAP_PORT = int(os.getenv("LDAP_PORT", "636"))
        self.LDAP_USE_SSL = _get_bool("LDAP_USE_SSL", True)
        # Default to validating LDAPS certificates; may be disabled explicitly
        self.LDAP_VALIDATE_CERT = _get_bool("LDAP_VALIDATE_CERT", True)
        # Optional override to explicitly skip cert checks
        self.LDAP_SKIP_CERT_CHECK = _get_bool("LDAP_SKIP_CERT_CHECK", False)
        if self.LDAP_SKIP_CERT_CHECK:
            self.LDAP_VALIDATE_CERT = False
        self.LDAP_AUTH = os.getenv("LDAP_AUTH", "NTLM").strip()
        # Explicit LDAP credentials (no implicit fallback)
        self.LDAP_USER = os.getenv("LDAP_USER")
        self.LDAP_PASSWORD = os.getenv("LDAP_PASSWORD")
        self.LDAP_BASE_DN = os.getenv("LDAP_BASE_DN", "")
        self.LDAP_USERS_OU_DN = os.getenv("LDAP_USERS_OU_DN")  # e.g., OU=Users,OU=HQ,DC=contoso,DC=local
        self.LDAP_DOMAIN = os.getenv("LDAP_DOMAIN")  # e.g., contoso.local (for UPN)

        # Identify which computer object's certificates to show (defaults from LDAP_HOST)
        self.SERVER_COMPUTER_NAME = os.getenv("SERVER_COMPUTER_NAME") or (
            (self.LDAP_HOST.split(":")[0].split("/")[-1] if self.LDAP_HOST else None)
        )
        # If FQDN present, we still try both dNSHostName and CN matches.

        # Authentication/authorization
        self.ADMIN_GROUP_NAME = os.getenv("ADMIN_GROUP_NAME")

        # Import/automation hardening
        self.IMPORT_MAX_BYTES = int(os.getenv("IMPORT_MAX_BYTES", str(2 * 1024 * 1024)))
        self.ALLOW_AUTO_GROUP_CREATE = _get_bool("ALLOW_AUTO_GROUP_CREATE", False)
        self.AUDIT_LOG_PATH = os.getenv("AUDIT_LOG_PATH") or str(BASE_DIR / "audit.log")
        # UI localization (default German because admins operate in German)
        self.UI_LANGUAGE = (os.getenv("UI_LANGUAGE") or "de").strip().lower() or "de"

    def validate(self) -> None:
        missing = []

        if not self.SECRET_KEY:
            missing.append("SECRET_KEY")
        # If USER_SOURCE=ad or CERT_SOURCE=ldap, ensure LDAP is configured
        if self.USER_SOURCE == "ad" or self.CERT_SOURCE == "ldap":
            if not self.LDAP_HOST:
                missing.append("LDAP_HOST")
            if not self.LDAP_BASE_DN:
                missing.append("LDAP_BASE_DN")
            if not self.LDAP_USER:
                missing.append("LDAP_USER")
            if not self.LDAP_PASSWORD:
                missing.append("LDAP_PASSWORD")
            if self.CERT_SOURCE == "ldap" and not self.SERVER_COMPUTER_NAME:
                missing.append("SERVER_COMPUTER_NAME")
        if missing:
            looked_in = _loaded_env_paths or [str(p) for p in _dedup_candidates]
            hint = (
                "; ".join(looked_in)
                if looked_in
                else f"{ENV_FILE} (and .env beside app)"
            )
            raise RuntimeError(
                "Missing required settings: "
                + ", ".join(missing)
                + ". Looked for environment variables in: "
                + hint
                + ". Ensure the file exists and keys are correctly named."
            )
        if self.IMPORT_MAX_BYTES <= 0:
            raise RuntimeError("IMPORT_MAX_BYTES must be a positive integer number of bytes.")


CONFIG = Settings()
