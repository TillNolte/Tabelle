import io
import json
import logging
import secrets
import socket
import ssl
import hashlib
from collections import deque
from datetime import datetime
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from config import CONFIG
from services.ldap_service import (
    LdapService,
    LdapSettings,
    LdapError,
    get_server_tls_certs,
)
from openpyxl import Workbook, load_workbook

UI_STRINGS: Dict[str, Dict[str, Any]] = {
    "de": {
        "lang": "de",
        "skip_link": "Zum Hauptinhalt springen",
        "nav_label": "Globale Navigation",
        "flash_region_label": "Systemmeldungen",
        "header": {
            "signed_in_as": "Angemeldet als",
            "admin_badge": "Admin",
            "readonly_badge": "Nur Lesen",
        },
        "nav_labels": {
            "dashboard": "Übersicht",
            "users": "Benutzer",
            "groups": "Gruppen",
            "certs": "Zertifikate",
            "logs": "Protokolle",
        },
        "buttons": {
            "login": "Anmelden",
            "logout": "Abmelden",
            "exit": "Beenden",
            "create": "Anlegen",
            "upload": "Hochladen",
            "save": "Speichern",
            "delete": "Loeschen",
            "add_member": "Mitglied hinzufuegen",
            "remove_member": "Mitglied entfernen",
            "update_description": "Beschreibung aktualisieren",
            "apply_filters": "Filter anwenden",
            "clear_filters": "Filter zurücksetzen",
            "refresh_health": "Status aktualisieren",
            "back": "Zurück",
        },
        "health": {
            "ldaps": "LDAPS",
            "bind": "Bind",
            "cert_expiry": "Zertifikat läuft ab",
            "issues": "Probleme",
        },
        "status": {
            "ok": "OK",
            "failed": "Fehler",
            "unavailable": "Keine Angabe",
            "enabled": "Aktiv",
            "disabled": "Deaktiviert",
        },
        "pagination": {
            "per_page_label": "Einträge pro Seite",
            "summary": "{start}-{end} von {total} Einträgen",
            "previous": "Zurueck",
            "next": "Weiter",
        },
        "common": {
            "download_excel": "Excel herunterladen",
            "download_json": "JSON herunterladen",
            "import_label": "JSON/Excel importieren",
            "import_hint": "Unterstuetzt JSON sowie Excel-Dateien bis zur Upload-Grenze.",
        },
        "users": {
            "heading": "Benutzer",
            "create_summary": "Benutzer erstellen",
            "create_intro": "Lege neue Konten mit sicheren Passwoertern an.",
            "table_caption": "Benutzerkonten mit Status und Gruppen",
            "no_data": "Keine Benutzer gefunden.",
            "filters": {
                "name": "Name",
                "email": "E-Mail",
                "status": "Status",
                "description": "Beschreibung",
                "last_logon": "Letzte Anmeldung",
                "groups": "Gruppen",
                "active": "Aktiv",
                "inactive": "Inaktiv",
            },
            "fields": {
                "name": "Benutzername",
                "password": "Kennwort",
                "description": "Beschreibung",
                "enabled": "Konto aktivieren",
                "email": "E-Mail",
                "last_logon": "Letzte Anmeldung",
                "groups": "Gruppen",
                "actions": "Aktionen",
            },
            "placeholders": {
                "create_name": "z. B. vorname.nachname",
                "create_password": "mind. 12 Zeichen, z. B. Herbst24!",
                "create_description": "Team oder Funktion",
                "filter_name": "Name durchsuchen",
                "filter_email": "E-Mail durchsuchen",
                "filter_description": "Beschreibung durchsuchen",
                "filter_last_logon": "z. B. 2024-10-31",
                "filter_group": "Gruppe suchen",
                "new_password": "Neues Kennwort (optional)",
                "groups": "z. B. Helpdesk, VPN-Benutzer",
            },
            "help": {
                "name": "Verwenden Sie das eindeutige SAM-Konto ohne Domaenenpraefix.",
                "password": "Mindestens 12 Zeichen mit Gross-/Kleinbuchstaben, Zahl und Sonderzeichen.",
                "description": "Optional: Kontext oder Verantwortlichkeit fuer das Konto.",
                "enabled": "Deaktivieren Sie das Kontrollkaestchen, um das Konto voruebergehend zu sperren.",
                "groups": "Mehrere Gruppen mit Komma trennen.",
                "import": "Importiert werden JSON- oder Excel-Dateien mit Benutzerlisten.",
            },
            "actions": {
                "save": "Speichern",
                "delete": "Loeschen",
                "confirm_delete": "Benutzer '{name}' loeschen?",
            },
        },
        "groups": {
            "heading": "Gruppen",
            "create_summary": "Gruppe erstellen",
            "create_intro": "Gruppiere Benutzer fuer Berechtigungen und Anwendungen.",
            "table_caption": "AD-Gruppen mit Mitgliedern",
            "edit_summary": "Details bearbeiten",
            "no_data": "Keine Gruppen gefunden.",
            "filters": {
                "group": "Gruppe",
                "users": "Benutzer",
                "count": "Mitglieder",
            },
            "fields": {
                "name": "Gruppenname",
                "description": "Beschreibung",
                "users": "Benutzer",
                "count": "Mitglieder",
                "actions": "Aktionen",
                "add_member": "Mitglied hinzufuegen (Benutzername)",
                "remove_member": "Mitglied entfernen (Benutzername)",
                "update_description": "Beschreibung aktualisieren",
            },
            "placeholders": {
                "name": "z. B. IT-Admins",
                "description": "Aufgabe oder Bereich",
                "filter_group": "Gruppe durchsuchen",
                "filter_member": "Benutzer suchen",
                "filter_count": "z. B. >=5",
                "member": "SAM-Account, z. B. m.mustermann",
            },
            "help": {
                "name": "Eindeutiger Gruppenname aus dem Verzeichnis.",
                "description": "Kurz beschreiben, wofuer die Gruppe verwendet wird.",
                "members": "Nur vorhandene Benutzerkonten hinzufuegen oder entfernen.",
                "import": "Importiert werden JSON- oder Excel-Gruppenlisten.",
            },
            "actions": {
                "delete_confirm": "Gruppe '{name}' loeschen?",
            },
        },
        "home": {
            "welcome_heading": "Willkommen",
            "welcome_intro": "Wählen Sie einen Bereich zur Verwaltung aus.",
            "buttons": {
                "certs": "LDAP-Zertifikate",
                "groups": "Gruppen",
                "users": "Benutzer",
                "logs": "Audit-Log",
            },
        },
        "login": {
            "heading": "Anmeldung",
            "username": "Benutzername",
            "password": "Kennwort",
            "submit": "Anmelden",
        },
        "certs": {
            "titles": {
                "server_ssl": "LDAP-Server SSL-Zertifikat",
                "ad_user": "Zertifikate (AD-Computer userCertificate)",
            },
            "table": {
                "subject": "Betreff",
                "issuer": "Aussteller",
                "sans": "Alternative Namen",
                "expires": "Laeuft ab",
                "fingerprints": "Fingerabdruecke",
                "none": "Keine",
                "sha256": "SHA-256",
                "sha1": "SHA-1",
                "no_data": "Keine Zertifikate gefunden.",
            },
        },
        "logs": {
            "heading": "Audit-Log",
            "search_label": "Suche",
            "search_placeholder": "Suchtext, Benutzer, Endpoint...",
            "apply": "Anwenden",
            "clear": "Filter zurücksetzen",
            "placeholders": {
                "timestamp": "z. B. 2024-11-30 12:00",
                "user": "Benutzer durchsuchen",
                "action": "Aktion durchsuchen",
                "endpoint": "Endpoint durchsuchen",
                "status": "Statuscode oder Text",
                "payload": "Payload-Hash durchsuchen",
                "details": "Meldung, JSON oder IP durchsuchen",
            },
            "table": {
                "timestamp": "Zeit (UTC)",
                "user": "Benutzer",
                "action": "Aktion",
                "endpoint": "Endpoint",
                "status": "Status",
                "payload": "Payload-Hash",
                "details": "Details",
                "success": "Erfolg",
                "failed": "Fehler",
                "empty": "Keine Audit-Einträge gefunden.",
            },
        },
    },
    "en": {
        "lang": "en",
        "skip_link": "Skip to main content",
        "nav_label": "Global navigation",
        "flash_region_label": "System messages",
        "header": {
            "signed_in_as": "Signed in as",
            "admin_badge": "Admin",
            "readonly_badge": "Read-only",
        },
        "nav_labels": {
            "dashboard": "Dashboard",
            "users": "Users",
            "groups": "Groups",
            "certs": "Certificates",
            "logs": "Logs",
        },
        "buttons": {
            "login": "Log in",
            "logout": "Log out",
            "exit": "Exit",
            "create": "Create",
            "upload": "Upload",
            "save": "Save",
            "delete": "Delete",
            "add_member": "Add member",
            "remove_member": "Remove member",
            "update_description": "Update description",
            "apply_filters": "Apply filters",
            "clear_filters": "Clear filters",
            "refresh_health": "Refresh health",
            "back": "Back",
        },
        "health": {
            "ldaps": "LDAPS",
            "bind": "Bind",
            "cert_expiry": "Certificate expires",
            "issues": "Issues",
        },
        "status": {
            "ok": "OK",
            "failed": "Failed",
            "unavailable": "Unavailable",
            "enabled": "Enabled",
            "disabled": "Disabled",
        },
        "pagination": {
            "per_page_label": "Rows per page",
            "summary": "{start}-{end} of {total} entries",
            "previous": "Previous",
            "next": "Next",
        },
        "common": {
            "download_excel": "Download Excel",
            "download_json": "Download JSON",
            "import_label": "Import JSON/Excel",
            "import_hint": "Upload JSON or Excel files up to the limit.",
        },
        "users": {
            "heading": "Users",
            "create_summary": "Create user",
            "create_intro": "Provision new accounts with secure passwords.",
            "table_caption": "User accounts with status and groups",
            "no_data": "No users retrieved.",
            "filters": {
                "name": "Name",
                "email": "Email",
                "status": "Enabled",
                "description": "Description",
                "last_logon": "Last logon",
                "groups": "Groups",
                "active": "Active",
                "inactive": "Inactive",
            },
            "fields": {
                "name": "Name",
                "password": "Password",
                "description": "Description",
                "enabled": "Enabled",
                "email": "Email",
                "last_logon": "Last logon",
                "groups": "Groups",
                "actions": "Actions",
            },
            "placeholders": {
                "create_name": "e.g. jane.doe",
                "create_password": "at least 12 chars, e.g. Autumn24!",
                "create_description": "Team or function",
                "filter_name": "Search name",
                "filter_email": "Search email",
                "filter_description": "Search description",
                "filter_last_logon": "e.g. 2024-10-31",
                "filter_group": "Search groups",
                "new_password": "New password (optional)",
                "groups": "e.g. Helpdesk, VPN Users",
            },
            "help": {
                "name": "Use the unique SAM account without the domain suffix.",
                "password": "At least 12 chars with upper/lower, number and symbol.",
                "description": "Optional context or responsibility.",
                "enabled": "Uncheck to disable the account temporarily.",
                "groups": "Separate multiple groups with commas.",
                "import": "Upload JSON or Excel user exports.",
            },
            "actions": {
                "save": "Save",
                "delete": "Delete",
                "confirm_delete": "Delete user '{name}'?",
            },
        },
        "groups": {
            "heading": "Groups",
            "create_summary": "Create group",
            "create_intro": "Collect users for permissions and apps.",
            "table_caption": "AD groups with members",
            "edit_summary": "Edit details",
            "no_data": "No groups retrieved.",
            "filters": {
                "group": "Group",
                "users": "Users",
                "count": "Count",
            },
            "fields": {
                "name": "Group name",
                "description": "Description",
                "users": "Users",
                "count": "Members",
                "actions": "Actions",
                "add_member": "Add member (username)",
                "remove_member": "Remove member (username)",
                "update_description": "Update description",
            },
            "placeholders": {
                "name": "e.g. IT-Admins",
                "description": "Purpose or scope",
                "filter_group": "Search group",
                "filter_member": "Search member",
                "filter_count": "e.g. >=5",
                "member": "SAM account, e.g. j.doe",
            },
            "help": {
                "name": "Provide the directory group name.",
                "description": "Briefly describe the group's purpose.",
                "members": "Only add/remove existing accounts.",
                "import": "Upload JSON or Excel group exports.",
            },
            "actions": {
                "delete_confirm": "Delete group '{name}'?",
            },
        },
        "home": {
            "welcome_heading": "Welcome",
            "welcome_intro": "Choose a section to manage.",
            "buttons": {
                "certs": "LDAP Certificates",
                "groups": "Groups",
                "users": "Users",
                "logs": "Audit Log",
            },
        },
        "login": {
            "heading": "Sign in",
            "username": "Username",
            "password": "Password",
            "submit": "Log in",
        },
        "certs": {
            "titles": {
                "server_ssl": "LDAP Server SSL Certificate",
                "ad_user": "Certificates (AD computer userCertificate)",
            },
            "table": {
                "subject": "Subject",
                "issuer": "Issuer",
                "sans": "SANs",
                "expires": "Expires",
                "fingerprints": "Fingerprints",
                "none": "None",
                "sha256": "SHA-256",
                "sha1": "SHA-1",
                "no_data": "No certificates retrieved.",
            },
        },
        "logs": {
            "heading": "Audit Log",
            "search_label": "Search",
            "search_placeholder": "Search text, user, endpoint...",
            "apply": "Apply",
            "clear": "Clear",
            "placeholders": {
                "timestamp": "e.g. 2024-11-30 12:00",
                "user": "Search user",
                "action": "Search action",
                "endpoint": "Search endpoint",
                "status": "Status code or text",
                "payload": "Search payload hash",
                "details": "Message, JSON or IP",
            },
            "table": {
                "timestamp": "Timestamp (UTC)",
                "user": "User",
                "action": "Action",
                "endpoint": "Endpoint",
                "status": "Status",
                "payload": "Payload hash",
                "details": "Details",
                "success": "Success",
                "failed": "Failed",
                "empty": "No audit entries found.",
            },
        },
    },
}

GLOBAL_NAV_ITEMS = [
    {"endpoint": "index", "label_key": "dashboard"},
    {"endpoint": "view_users", "label_key": "users"},
    {"endpoint": "view_groups", "label_key": "groups"},
    {"endpoint": "view_certs", "label_key": "certs"},
    {"endpoint": "view_logs", "label_key": "logs", "requires_admin": True},
]

TABLE_PAGE_SIZES = (25, 50, 100, 250)


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = CONFIG.SECRET_KEY
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = CONFIG.LDAP_USE_SSL
    app.config["MAX_CONTENT_LENGTH"] = CONFIG.IMPORT_MAX_BYTES

    audit_logger = logging.getLogger("audit")
    audit_logger.setLevel(logging.INFO)
    if not audit_logger.handlers:
        log_path = Path(CONFIG.AUDIT_LOG_PATH)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_path, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        audit_logger.addHandler(handler)

    def _ensure_audit_state() -> None:
        if not hasattr(g, "audit_action"):
            g.audit_action = None
        if not hasattr(g, "audit_fields"):
            g.audit_fields = {}
        if not hasattr(g, "audit_force_success"):
            g.audit_force_success = None

    def _set_audit_context(action: Optional[str] = None, **fields: Any) -> None:
        _ensure_audit_state()
        if action:
            g.audit_action = action
        if fields:
            g.audit_fields.update(fields)

    def _set_audit_result(success: Optional[bool]) -> None:
        _ensure_audit_state()
        g.audit_force_success = success

    def _audit_payload_hash() -> str:
        try:
            body = request.get_data(cache=True) or b""
            if not body:
                return ""
            return hashlib.sha256(body).hexdigest()
        except Exception:
            return ""

    def _record_audit(action: str, success: bool, status_code: int, message: str = "", extra: Optional[Dict[str, Any]] = None) -> None:
        try:
            entry: Dict[str, Any] = {
                "timestamp": datetime.utcnow().isoformat(timespec="seconds") + "Z",
                "who": session.get("user") or "anonymous",
                "action": action,
                "endpoint": request.endpoint or "",
                "method": request.method,
                "path": request.path,
                "status": status_code,
                "success": bool(success),
                "message": message,
                "remote_addr": request.remote_addr,
            }
            payload_hash = _audit_payload_hash()
            if payload_hash:
                entry["payload_sha256"] = payload_hash
            if extra:
                entry.update(extra)
            audit_logger.info(json.dumps(entry, ensure_ascii=False))
        except Exception:
            logging.exception("Failed to write audit entry")

    def _read_audit_entries(limit: int = 500) -> List[Dict[str, Any]]:
        path = Path(CONFIG.AUDIT_LOG_PATH)
        if not path.exists():
            return []
        matches: deque[str] = deque(maxlen=limit)
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                matches.append(line.strip())
        entries: List[Dict[str, Any]] = []
        for line in reversed(matches):
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                entries.append({"raw": line})
        return entries

    # Basic logging (avoid logging sensitive config)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")

    CONFIG.validate()

    def _ldap_required() -> bool:
        return CONFIG.USER_SOURCE == "ad" or CONFIG.CERT_SOURCE == "ldap"

    def _build_ldap_client() -> Optional[LdapService]:
        if not _ldap_required():
            return None
        return LdapService(
            LdapSettings(
                host=CONFIG.LDAP_HOST,
                port=CONFIG.LDAP_PORT,
                use_ssl=CONFIG.LDAP_USE_SSL,
                validate_cert=CONFIG.LDAP_VALIDATE_CERT,
                auth=CONFIG.LDAP_AUTH,
                user=CONFIG.LDAP_USER,
                password=CONFIG.LDAP_PASSWORD,
                base_dn=CONFIG.LDAP_BASE_DN,
                users_ou_dn=CONFIG.LDAP_USERS_OU_DN,
                domain=CONFIG.LDAP_DOMAIN,
            )
        )

    def _get_ldap_client() -> LdapService:
        client = g.get("_ldap_client")
        if client is None:
            client = _build_ldap_client()
            if client is None:
                raise RuntimeError("LDAP-backed features are disabled.")
            g._ldap_client = client
        return client

    @app.teardown_appcontext
    def _close_ldap_client(_exc: Optional[BaseException]) -> None:
        client = g.pop("_ldap_client", None)
        if client:
            client.close()

    def _ensure_csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_hex(32)
            session["_csrf_token"] = token
        return token

    app.jinja_env.globals["csrf_token"] = _ensure_csrf_token

    CSRF_EXEMPT: Set[str] = set()

    @app.before_request
    def _init_request_state() -> None:
        g.audit_action = None
        g.audit_fields = {}
        g.audit_force_success = None

    @app.before_request
    def _csrf_protect() -> Optional[Response]:
        if request.method in {"GET", "HEAD", "OPTIONS"}:
            return None
        endpoint = request.endpoint or ""
        if endpoint in CSRF_EXEMPT or endpoint.startswith("static"):
            return None
        token = session.get("_csrf_token")
        sent_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not token or not sent_token or token != sent_token:
            abort(400)
        return None

    AUTH_EXEMPT = {"login", "perform_login", "static"}

    @app.before_request
    def _require_login() -> Optional[Response]:
        endpoint = request.endpoint or ""
        if endpoint in AUTH_EXEMPT or endpoint.startswith("static") or request.method == "OPTIONS":
            return None
        if session.get("user"):
            return None
        next_url = request.full_path if request.full_path else request.path
        return redirect(url_for("login", next=_safe_next_url(next_url)))

    @app.before_request
    def _enforce_admin_for_writes() -> Optional[Response]:
        if request.method in {"GET", "HEAD", "OPTIONS"}:
            return None
        endpoint = request.endpoint or ""
        if endpoint in AUTH_EXEMPT or endpoint.startswith("static"):
            return None
        if _current_user_is_admin():
            return None
        abort(403)

    @app.after_request
    def _audit_after_request(response: Response):
        if request.method in {"GET", "HEAD", "OPTIONS"}:
            return response
        endpoint = request.endpoint or ""
        if endpoint in AUTH_EXEMPT or endpoint.startswith("static"):
            return response
        action = getattr(g, "audit_action", None) or endpoint or request.path
        extra = dict(getattr(g, "audit_fields", {}) or {})
        override = getattr(g, "audit_force_success", None)
        success_flag = response.status_code < 400 if override is None else bool(override)
        _record_audit(action, success_flag, response.status_code, response.status, extra)
        return response

    @app.teardown_request
    def _audit_on_exception(exc: Optional[BaseException]) -> None:
        if exc is None:
            return
        try:
            if request.method in {"GET", "HEAD", "OPTIONS"}:
                return
            endpoint = request.endpoint or ""
            if endpoint in AUTH_EXEMPT or endpoint.startswith("static"):
                return
            action = getattr(g, "audit_action", None) or endpoint or request.path
            extra = dict(getattr(g, "audit_fields", {}) or {})
            extra["error"] = str(exc)
            _record_audit(action, False, 500, "Exception", extra)
        except Exception:
            pass

    def _format_login_name(username: str) -> str:
        if not username:
            return ""
        if CONFIG.LDAP_DOMAIN and "@" not in username and "\\" not in username:
            return f"{username}@{CONFIG.LDAP_DOMAIN}"
        return username

    def _sam_from_login(username: str) -> str:
        if not username:
            return ""
        if "@" in username:
            return username.split("@", 1)[0]
        if "\\" in username:
            return username.split("\\", 1)[1]
        return username

    def _safe_next_url(candidate: Optional[str]) -> str:
        if not candidate:
            return url_for("index")
        if candidate.startswith(("http://", "https://")):
            return url_for("index")
        return candidate

    def _current_user_is_admin() -> bool:
        if "is_admin" in session:
            return bool(session.get("is_admin"))
        if not CONFIG.ADMIN_GROUP_NAME:
            return bool(session.get("user"))
        return False

    def _resolve_ui_language() -> str:
        lang = session.get("ui_lang") or CONFIG.UI_LANGUAGE or "de"
        return lang if lang in UI_STRINGS else "de"

    def _get_ui_texts() -> Dict[str, Any]:
        lang = _resolve_ui_language()
        return UI_STRINGS.get(lang, UI_STRINGS["de"])

    def _build_nav_links(texts: Dict[str, Any]) -> List[Dict[str, Any]]:
        nav_labels = texts.get("nav_labels", {})
        links: List[Dict[str, Any]] = []
        active_endpoint = request.endpoint or ""
        for item in GLOBAL_NAV_ITEMS:
            label = nav_labels.get(item["label_key"], item["label_key"].title())
            requires_admin = item.get("requires_admin", False)
            disabled = requires_admin and not _current_user_is_admin()
            url_value = url_for(item["endpoint"]) if not disabled else None
            links.append(
                {
                    "endpoint": item["endpoint"],
                    "label": label,
                    "url": url_value,
                    "disabled": disabled,
                    "aria_current": "page" if active_endpoint == item["endpoint"] else None,
                }
            )
        return links

    def _paginate_list(items: Sequence[Any], default_per_page: int = 50) -> Dict[str, Any]:
        try:
            per_page = int(request.args.get("per_page", default_per_page))
        except (TypeError, ValueError):
            per_page = default_per_page
        min_size = min(TABLE_PAGE_SIZES)
        max_size = max(TABLE_PAGE_SIZES)
        per_page = max(min_size, min(max_size, per_page))
        total = len(items)
        try:
            page = int(request.args.get("page", 1))
        except (TypeError, ValueError):
            page = 1
        pages = max(1, (total + per_page - 1) // per_page)
        page = max(1, min(page, pages))
        start = (page - 1) * per_page
        end = min(start + per_page, total)
        sliced = list(items[start:end])
        return {
            "items": sliced,
            "page": page,
            "pages": pages,
            "per_page": per_page,
            "total": total,
            "start": start + 1 if total else 0,
            "end": end,
            "has_previous": page > 1,
            "has_next": page < pages,
            "previous_page": page - 1 if page > 1 else None,
            "next_page": page + 1 if page < pages else None,
        }

    def _authenticate_user(username: str, password: str) -> Tuple[bool, bool]:
        if not username or not password:
            return False, False
        if not _ldap_required():
            return False, False
        login_name = _format_login_name(username)
        try:
            auth_client = LdapService(
                LdapSettings(
                    host=CONFIG.LDAP_HOST,
                    port=CONFIG.LDAP_PORT,
                    use_ssl=CONFIG.LDAP_USE_SSL,
                    validate_cert=CONFIG.LDAP_VALIDATE_CERT,
                    auth=CONFIG.LDAP_AUTH,
                    user=login_name,
                    password=password,
                    base_dn=CONFIG.LDAP_BASE_DN,
                    users_ou_dn=CONFIG.LDAP_USERS_OU_DN,
                    domain=CONFIG.LDAP_DOMAIN,
                )
            )
            auth_client.close()
        except LdapError:
            return False, False
        is_admin = True
        if CONFIG.ADMIN_GROUP_NAME:
            is_admin = False
            service_client = _build_ldap_client()
            if service_client is None:
                return False, False
            try:
                is_admin = service_client.user_in_group(_sam_from_login(username), CONFIG.ADMIN_GROUP_NAME)
            finally:
                service_client.close()
        return True, is_admin

    def _collect_user_filters() -> Dict[str, Any]:
        return {
            "filter_name": request.args.get("name") or "",
            "filter_email": request.args.get("email") or "",
            "filter_description": request.args.get("description") or "",
            "filter_group": request.args.get("group") or "",
            "filter_last_logon": request.args.get("last_logon") or "",
            "filter_active": request.args.get("active") is not None,
            "filter_inactive": request.args.get("inactive") is not None,
        }

    def _apply_user_filters(users: List[Dict[str, Any]], filters: Dict[str, Any]) -> List[Dict[str, Any]]:
        name_q = filters["filter_name"].strip().lower()
        email_q = filters["filter_email"].strip().lower()
        description_q = filters["filter_description"].strip().lower()
        group_q = filters["filter_group"].strip().lower()
        last_logon_q = filters["filter_last_logon"].strip().lower()
        active_q = bool(filters["filter_active"])
        inactive_q = bool(filters["filter_inactive"])

        def _match_status(u: Dict[str, Any]) -> bool:
            enabled = bool(u.get("Enabled"))
            if active_q and not inactive_q:
                return enabled
            if inactive_q and not active_q:
                return not enabled
            return True

        def _contains(value: Any, needle: str) -> bool:
            return needle in str(value or "").lower()

        def _match_groups(groups: Any, needle: str) -> bool:
            if not needle:
                return True
            if not groups:
                return False
            if isinstance(groups, list):
                iterable = groups
            else:
                iterable = [groups]
            return any(_contains(item, needle) for item in iterable)

        filtered: List[Dict[str, Any]] = []
        for user in users:
            if name_q and not _contains(user.get("Name"), name_q):
                continue
            if email_q and not _contains(user.get("Email"), email_q):
                continue
            if last_logon_q and not _contains(user.get("LastLogon"), last_logon_q):
                continue
            if description_q and not _contains(user.get("Description"), description_q):
                continue
            if not _match_groups(user.get("Groups"), group_q):
                continue
            if not _match_status(user):
                continue
            filtered.append(user)
        return filtered

    def _collect_group_filters() -> Dict[str, Any]:
        return {
            "filter_group_name": request.args.get("group_name") or "",
            "filter_group_member": request.args.get("member") or "",
            "filter_group_count": request.args.get("count") or "",
        }

    def _apply_group_filters(groups: List[Dict[str, Any]], filters: Dict[str, Any]) -> List[Dict[str, Any]]:
        name_q = filters["filter_group_name"].strip().lower()
        member_q = filters["filter_group_member"].strip().lower()
        count_q = filters["filter_group_count"].strip()

        def _contains(value: Any, needle: str) -> bool:
            return needle in str(value or "").lower()

        def _match_members(members: Any, needle: str) -> bool:
            if not needle:
                return True
            if not members:
                return False
            iterable = members if isinstance(members, list) else [members]
            return any(_contains(m, needle) for m in iterable)

        filtered: List[Dict[str, Any]] = []
        for group in groups:
            if name_q and not _contains(group.get("Name"), name_q):
                continue
            members = group.get("Users") or []
            if member_q and not _match_members(members, member_q):
                continue
            if count_q:
                count_val = len(members) if isinstance(members, list) else 0
                if count_q.isdigit():
                    if count_val != int(count_q):
                        continue
                else:
                    if count_q.lower() not in str(count_val):
                        continue
            filtered.append(group)
        return filtered

    def _collect_log_filters() -> Dict[str, Any]:
        details_value = request.args.get("details")
        if details_value is None:
            details_value = request.args.get("q") or ""
        return {
            "filter_timestamp": request.args.get("timestamp") or "",
            "filter_user": request.args.get("user") or "",
            "filter_action": request.args.get("action") or "",
            "filter_endpoint": request.args.get("endpoint") or "",
            "filter_status": request.args.get("status") or "",
            "filter_payload": request.args.get("payload") or "",
            "filter_details": details_value or "",
            "filter_success": "success" in request.args,
            "filter_failure": "failure" in request.args,
        }

    def _apply_log_filters(entries: List[Dict[str, Any]], filters: Dict[str, Any]) -> List[Dict[str, Any]]:
        timestamp_q = filters["filter_timestamp"].strip().lower()
        user_q = filters["filter_user"].strip().lower()
        action_q = filters["filter_action"].strip().lower()
        endpoint_q = filters["filter_endpoint"].strip().lower()
        status_q = filters["filter_status"].strip().lower()
        payload_q = filters["filter_payload"].strip().lower()
        details_q = filters["filter_details"].strip().lower()
        success_only = bool(filters["filter_success"])
        failure_only = bool(filters["filter_failure"])

        def _contains(value: Any, needle: str) -> bool:
            return needle in str(value or "").lower()

        def _details_blob(entry: Dict[str, Any]) -> str:
            extras: Dict[str, Any] = {}
            for key, value in entry.items():
                if key not in {
                    "timestamp",
                    "who",
                    "action",
                    "endpoint",
                    "path",
                    "method",
                    "status",
                    "success",
                    "message",
                    "remote_addr",
                    "payload_sha256",
                }:
                    extras[key] = value
            parts: List[str] = []
            if entry.get("message"):
                parts.append(str(entry.get("message")))
            if extras:
                try:
                    parts.append(json.dumps(extras, ensure_ascii=False))
                except Exception:
                    parts.append(str(extras))
            raw_value = entry.get("raw")
            if raw_value:
                parts.append(str(raw_value))
            return " ".join(parts)

        def _match_success(entry: Dict[str, Any]) -> bool:
            success_flag = bool(entry.get("success"))
            if success_only and not failure_only:
                return success_flag
            if failure_only and not success_only:
                return not success_flag
            return True

        filtered_entries: List[Dict[str, Any]] = []
        for entry in entries:
            if timestamp_q and not _contains(entry.get("timestamp") or entry.get("time"), timestamp_q):
                continue
            if user_q and not _contains(entry.get("who") or entry.get("user"), user_q):
                continue
            if action_q and not _contains(entry.get("action"), action_q):
                continue
            endpoint_value = entry.get("endpoint") or entry.get("path")
            if endpoint_q and not _contains(endpoint_value, endpoint_q):
                continue
            if status_q and not _contains(entry.get("status"), status_q):
                continue
            if payload_q and not _contains(entry.get("payload_sha256"), payload_q):
                continue
            if not _match_success(entry):
                continue
            if details_q and not _contains(_details_blob(entry), details_q):
                continue
            filtered_entries.append(entry)
        return filtered_entries

    def _excel_response(filename: str, headers: List[str], rows: List[List[Any]]) -> Response:
        wb = Workbook()
        ws = wb.active
        ws.title = "Data"
        ws.append(headers)
        for row in rows:
            ws.append(row)
        stream = io.BytesIO()
        wb.save(stream)
        stream.seek(0)
        return send_file(
            stream,
            as_attachment=True,
            download_name=filename,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

    def _json_response(filename: str, payload: Any) -> Response:
        body = json.dumps(payload, ensure_ascii=False, indent=2)
        return Response(
            body,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def _load_records_from_storage(storage, label: str) -> List[Dict[str, Any]]:
        if storage is None or not storage.filename:
            raise ValueError("No file provided.")
        name = storage.filename.lower()
        allowed_mimes = {
            "application/json",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "application/vnd.ms-excel",
            "text/plain",
        }
        if storage.mimetype and storage.mimetype not in allowed_mimes:
            raise ValueError(f"Unsupported content type for {label}.")
        data = storage.read(CONFIG.IMPORT_MAX_BYTES + 1)
        if len(data) > CONFIG.IMPORT_MAX_BYTES:
            raise ValueError(f"Uploaded file exceeds {CONFIG.IMPORT_MAX_BYTES} bytes.")
        if not data:
            raise ValueError("Uploaded file was empty.")
        if name.endswith(".json"):
            parsed = json.loads(data.decode("utf-8"))
            if isinstance(parsed, dict):
                # Accept wrapped payload such as {"users": [...]}
                parsed = next((v for v in parsed.values() if isinstance(v, list)), [])
            if not isinstance(parsed, list):
                raise ValueError("JSON import must be an array of records.")
            return [dict(record) for record in parsed]
        if name.endswith(".xlsx") or name.endswith(".xlsm") or name.endswith(".xls"):
            wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
            sheet = wb.active
            rows = list(sheet.iter_rows(values_only=True))
            if not rows:
                return []
            headers = [str(cell or "").strip() for cell in rows[0]]
            results: List[Dict[str, Any]] = []
            for raw in rows[1:]:
                if all(cell is None for cell in raw):
                    continue
                record = {}
                for idx, header in enumerate(headers):
                    if not header:
                        continue
                    value = raw[idx] if idx < len(raw) else None
                    if isinstance(value, str):
                        record[header] = value.strip()
                    else:
                        record[header] = value
                results.append(record)
            return results
        raise ValueError(f"Unsupported file format for {label}. Use JSON or Excel (.xlsx).")

    def _to_bool(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if value is None:
            return False
        if isinstance(value, (int, float)):
            return value != 0
        text = str(value).strip().lower()
        return text in {"1", "true", "yes", "y", "on", "enabled"}

    def _parse_group_list(groups_value: Any) -> List[str]:
        if not groups_value:
            return []
        if isinstance(groups_value, (list, tuple, set)):
            iterable: Sequence[Any] = groups_value
        else:
            iterable = str(groups_value).split(",")
        cleaned: List[str] = []
        for item in iterable:
            name = str(item or "").strip()
            if name and name.lower() not in {g.lower() for g in cleaned}:
                cleaned.append(name)
        return cleaned

    def _perform_health_check() -> Dict[str, Any]:
        status: Dict[str, Any] = {
            "ldaps_reachable": False,
            "bind_ok": False,
            "cert_expiry": None,
            "errors": [],
        }
        ldap_client: Optional[LdapService] = None
        if not _ldap_required():
            status["errors"].append("LDAP client not configured.")
            return status
        host = (CONFIG.LDAP_HOST or "").split("/")[-1]
        host = host.split(":")[0] if host else CONFIG.LDAP_HOST
        try:
            ldap_client = _build_ldap_client()
            if ldap_client is None:
                status["errors"].append("LDAP client not available.")
                return status
            ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
            if not CONFIG.LDAP_VALIDATE_CERT:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, CONFIG.LDAP_PORT), timeout=3.0) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                    status["ldaps_reachable"] = True
                    try:
                        cert = ssock.getpeercert()
                        status["cert_expiry"] = cert.get("notAfter")
                    except Exception:
                        pass
            status["bind_ok"] = bool(ldap_client.conn and ldap_client.conn.bound)
            if not status["bind_ok"]:
                status["errors"].append("LDAP bind failed.")
            certs = get_server_tls_certs(
                host=host,
                port=CONFIG.LDAP_PORT,
                validate=CONFIG.LDAP_VALIDATE_CERT,
            )
            if certs:
                status["cert_expiry"] = certs[0].get("NotAfter")
        except Exception as exc:
            status["errors"].append(f"Health check failed: {exc}")
        finally:
            if ldap_client:
                ldap_client.close()
        return status

    app.config["HEALTH_STATUS"] = _perform_health_check()

    @app.context_processor
    def _inject_health() -> Dict[str, Any]:
        texts = _get_ui_texts()
        return {
            "health_status": app.config.get("HEALTH_STATUS"),
            "current_user": session.get("user"),
            "is_admin": _current_user_is_admin(),
            "ui_lang": texts.get("lang", _resolve_ui_language()),
            "ui_texts": texts,
            "global_nav_links": _build_nav_links(texts),
        }

    @app.get("/login")
    def login():
        if session.get("user"):
            return redirect(url_for("index"))
        next_param = _safe_next_url(request.args.get("next"))
        return render_template("login.html", next=next_param)

    @app.post("/login")
    def perform_login():
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        next_url = _safe_next_url(request.form.get("next"))
        ok, is_admin = _authenticate_user(username, password)
        if not ok:
            flash("Login failed. Check your credentials and group membership.", "error")
            return redirect(url_for("login", next=next_url))
        session["user"] = _sam_from_login(username) or username
        session["is_admin"] = bool(is_admin)
        session.pop("_csrf_token", None)
        flash("Login successful.", "success")
        return redirect(next_url)

    @app.post("/logout")
    def logout():
        session.clear()
        flash("Logged out.", "success")
        return redirect(url_for("login"))

    @app.post("/health/refresh")
    def refresh_health():
        app.config["HEALTH_STATUS"] = _perform_health_check()
        flash("Health check refreshed.", "success")
        return redirect(request.referrer or url_for("index"))

    def _fetch_users() -> List[Dict[str, Any]]:
        if CONFIG.USER_SOURCE == "ad":
            client = _get_ldap_client()
            return client.list_users()
        # If a non-AD user source is configured, it is disabled by default.
        # To enable alternatives, implement a non-AD backend explicitly.
        return []

    def _fetch_certs() -> List[Dict[str, Any]]:
        # Retrieve certificates either from AD (computer object's userCertificate)
        # or directly from the LDAP server's SSL endpoint, based on CERT_SOURCE.
        if CONFIG.CERT_SOURCE == "ldap":
            ldap_client = _get_ldap_client()
            target = CONFIG.SERVER_COMPUTER_NAME or ""
            return ldap_client.list_machine_certs(target)
        if CONFIG.CERT_SOURCE in ("ssl", "ldaps", "server_ssl"):
            host = (CONFIG.LDAP_HOST or "").split("/")[-1]
            host = host.split(":")[0] if host else ""
            port = CONFIG.LDAP_PORT
            validate = CONFIG.LDAP_VALIDATE_CERT
            return get_server_tls_certs(host, port, validate)
        return []

    @app.get("/")
    def index():
        # Landing page with navigation buttons only; no data fetched here.
        return render_template("index.html")

    @app.get("/users")
    def view_users():
        users: List[Dict[str, Any]] = []
        try:
            users = _fetch_users()
        except (LdapError, RuntimeError) as e:
            logging.exception("Failed to fetch users")
            flash(f"Failed to fetch users: {e}", "error")
        filters = _collect_user_filters()
        try:
            users = _apply_user_filters(users, filters)
        except Exception:
            logging.exception("User filtering failed")
        pagination = _paginate_list(users, default_per_page=50)
        paged_users = pagination.pop("items")
        return render_template(
            "users.html",
            users=paged_users,
            users_pagination=pagination,
            table_page_sizes=TABLE_PAGE_SIZES,
            **filters,
        )

    @app.get("/groups")
    def view_groups():
        users: List[Dict[str, Any]] = []
        groups: List[Dict[str, Any]] = []
        try:
            users = _fetch_users()
            if CONFIG.USER_SOURCE == "ad":
                ldap_client = _get_ldap_client()
                user_dns = {u.get("DN") for u in users if isinstance(u, dict) and u.get("DN")}
                groups = ldap_client.list_groups(user_dns_filter=user_dns or None)
        except (LdapError, RuntimeError) as e:
            logging.exception("Failed to fetch groups")
            flash(f"Failed to fetch groups: {e}", "error")
        filters = _collect_group_filters()
        try:
            groups = _apply_group_filters(groups, filters)
        except Exception:
            logging.exception("Group filtering failed")
        pagination = _paginate_list(groups, default_per_page=50)
        paged_groups = pagination.pop("items")
        return render_template(
            "groups.html",
            users=users,
            groups=paged_groups,
            groups_pagination=pagination,
            table_page_sizes=TABLE_PAGE_SIZES,
            **filters,
        )

    @app.get("/users/export/<fmt>")
    def export_users(fmt: str):
        users: List[Dict[str, Any]] = []
        try:
            users = _fetch_users()
        except (LdapError, RuntimeError) as e:
            logging.exception("Failed to fetch users for export")
            flash(f"Failed to fetch users: {e}", "error")
        filters = _collect_user_filters()
        try:
            users = _apply_user_filters(users, filters)
        except Exception:
            logging.exception("User filtering failed during export")
        if fmt == "json":
            return _json_response("users.json", users)
        if fmt == "excel":
            headers = ["Name", "Email", "Enabled", "Description", "Last Logon", "Groups"]
            rows: List[List[Any]] = []
            for user in users:
                rows.append([
                    user.get("Name") or "",
                    user.get("Email") or "",
                    "Yes" if user.get("Enabled") else "No",
                    user.get("Description") or "",
                    user.get("LastLogon") or "",
                    ", ".join(user.get("Groups") or []),
                ])
            return _excel_response("users.xlsx", headers, rows)
        abort(404)

    @app.post("/users/import")
    def import_users():
        if CONFIG.USER_SOURCE != "ad":
            flash("LDAP-backed user management is disabled.", "error")
            return redirect(url_for("view_users"))
        _set_audit_context(action="users.import")
        ldap_client = _get_ldap_client()
        storage = request.files.get("file")
        try:
            records = _load_records_from_storage(storage, "users")
            _set_audit_context(records=len(records))
            existing_users = {str(u.get("Name") or "").lower(): u for u in _fetch_users()}
            existing_groups_raw = ldap_client.list_groups()
            existing_groups = {g.get("Name", "").lower(): g for g in existing_groups_raw}
            imported = 0
            created = 0
            for record in records:
                name = str(record.get("Name") or "").strip()
                if not name:
                    continue
                name_key = name.lower()
                email = record.get("Email") or ""
                description = record.get("Description") or ""
                enabled = _to_bool(record.get("Enabled"))
                password = record.get("Password") or None
                desired_groups = _parse_group_list(record.get("Groups"))
                original_groups = existing_users.get(name_key, {}).get("Groups") or []
                upn_value = None
                for key in ("UserPrincipalName", "UPN", "Login", "userPrincipalName"):
                    if key in record:
                        upn_value = record.get(key)
                        break
                if upn_value is None:
                    user_principal_name = None
                elif isinstance(upn_value, str):
                    user_principal_name = upn_value.strip()
                else:
                    user_principal_name = str(upn_value).strip()
                try:
                    updated_name = ldap_client.update_user(
                        name=name,
                        new_name=None,
                        description=description,
                        password=password,
                        enabled=enabled,
                        email=email,
                        user_principal_name=user_principal_name,
                    )
                    updated_key = updated_name.lower()
                    existing_users.setdefault(updated_key, existing_users.pop(name_key, {}))
                    current_groups = existing_users.get(updated_key, {}).get("Groups") or original_groups
                except LdapError as exc:
                    if "not found" not in str(exc).lower():
                        raise
                    if not password:
                        password = secrets.token_urlsafe(16)
                    ldap_client.add_user(
                        name=name,
                        password=password,
                        description=description or None,
                        enabled=enabled,
                        email=email or None,
                        user_principal_name=user_principal_name,
                    )
                    updated_name = name
                    updated_key = updated_name.lower()
                    existing_users[updated_key] = {"Groups": []}
                    current_groups = []
                    created += 1
                desired_map = {g.lower(): g for g in desired_groups}
                current_map = {g.lower(): g for g in current_groups}
                to_add = desired_map.keys() - current_map.keys()
                to_remove = current_map.keys() - desired_map.keys()
                for key in to_add:
                    group_name = desired_map[key]
                    if key not in existing_groups:
                        if not CONFIG.ALLOW_AUTO_GROUP_CREATE:
                            logging.warning(
                                "Skipping unknown group %s (auto-create disabled).", group_name
                            )
                            continue
                        try:
                            ldap_client.add_group(group_name)
                            existing_groups[key] = {"Name": group_name, "Users": []}
                        except LdapError as exc:
                            logging.warning("Failed to auto-create group %s: %s", group_name, exc)
                            continue
                    try:
                        ldap_client.group_add_user(group_name=desired_map[key], user_name=updated_name)
                    except LdapError as exc:
                        logging.warning("Failed to add %s to %s: %s", updated_name, desired_map[key], exc)
                for key in to_remove:
                    group_name = current_map[key]
                    try:
                        ldap_client.group_remove_user(group_name=group_name, user_name=updated_name)
                    except LdapError as exc:
                        logging.warning("Failed to remove %s from %s: %s", updated_name, group_name, exc)
                existing_users[updated_key]["Groups"] = desired_groups
                imported += 1
            flash(f"Imported {imported} user rows (created {created}).", "success")
            _set_audit_context(imported=imported, created=created)
        except Exception as exc:
            logging.exception("User import failed")
            _set_audit_result(False)
            _set_audit_context(error=str(exc))
            flash(f"User import failed: {exc}", "error")
        return redirect(url_for("view_users"))

    @app.get("/groups/export/<fmt>")
    def export_groups(fmt: str):
        users: List[Dict[str, Any]] = []
        groups: List[Dict[str, Any]] = []
        try:
            users = _fetch_users()
            if CONFIG.USER_SOURCE == "ad":
                ldap_client = _get_ldap_client()
                user_dns = {u.get("DN") for u in users if isinstance(u, dict) and u.get("DN")}
                groups = ldap_client.list_groups(user_dns_filter=user_dns or None)
        except (LdapError, RuntimeError) as e:
            logging.exception("Failed to fetch groups for export")
            flash(f"Failed to fetch groups: {e}", "error")
        filters = _collect_group_filters()
        try:
            groups = _apply_group_filters(groups, filters)
        except Exception:
            logging.exception("Group filtering failed during export")
        if fmt == "json":
            return _json_response("groups.json", groups)
        if fmt == "excel":
            headers = ["Group", "Users", "Count"]
            rows: List[List[Any]] = []
            for group in groups:
                members = group.get("Users") or []
                rows.append([
                    group.get("Name") or "",
                    ", ".join(members),
                    len(members),
                ])
            return _excel_response("groups.xlsx", headers, rows)
        abort(404)

    @app.post("/groups/import")
    def import_groups():
        if CONFIG.USER_SOURCE != "ad":
            flash("LDAP-backed group management is disabled.", "error")
            return redirect(url_for("view_groups"))
        _set_audit_context(action="groups.import")
        ldap_client = _get_ldap_client()
        storage = request.files.get("file")
        try:
            records = _load_records_from_storage(storage, "groups")
            _set_audit_context(records=len(records))
            users_index = {str(u.get("Name") or "").lower(): u for u in _fetch_users()}
            groups_index_raw = ldap_client.list_groups()
            groups_index = {g.get("Name", "").lower(): g for g in groups_index_raw}
            imported = 0
            created = 0
            for record in records:
                group_name = str(record.get("Group") or "").strip()
                if not group_name:
                    continue
                group_key = group_name.lower()
                desired_users = _parse_group_list(record.get("Users"))
                if group_key not in groups_index:
                    if not CONFIG.ALLOW_AUTO_GROUP_CREATE:
                        logging.warning(
                            "Skipping group %s (auto-create disabled during import).", group_name
                        )
                        continue
                    try:
                        ldap_client.add_group(group_name)
                        groups_index[group_key] = {"Name": group_name, "Users": []}
                        created += 1
                    except LdapError as exc:
                        logging.warning("Failed to create group %s: %s", group_name, exc)
                        continue
                current_users = groups_index[group_key].get("Users") or []
                current_map = {u.lower(): u for u in current_users}
                desired_map = {u.lower(): u for u in desired_users}
                to_add = desired_map.keys() - current_map.keys()
                to_remove = current_map.keys() - desired_map.keys()
                for key in to_add:
                    user_name = desired_map[key]
                    if key not in users_index:
                        logging.warning("Skipping unknown user %s for group %s", user_name, group_name)
                        continue
                    try:
                        ldap_client.group_add_user(group_name=group_name, user_name=user_name)
                    except LdapError as exc:
                        logging.warning("Failed to add %s to %s: %s", user_name, group_name, exc)
                        continue
                for key in to_remove:
                    user_name = current_map[key]
                    try:
                        ldap_client.group_remove_user(group_name=group_name, user_name=user_name)
                    except LdapError as exc:
                        logging.warning("Failed to remove %s from %s: %s", user_name, group_name, exc)
                groups_index[group_key]["Users"] = desired_users
                imported += 1
            flash(f"Imported {imported} group rows (created {created}).", "success")
            _set_audit_context(imported=imported, created=created)
        except Exception as exc:
            logging.exception("Group import failed")
            _set_audit_result(False)
            _set_audit_context(error=str(exc))
            flash(f"Group import failed: {exc}", "error")
        return redirect(url_for("view_groups"))

    @app.get("/certs")
    def view_certs():
        certs: List[Dict[str, Any]] = []
        try:
            certs = _fetch_certs()
        except (LdapError,) as e:
            logging.exception("Failed to fetch certificates")
            flash(f"Failed to fetch certificates: {e}", "error")
        certs_title_key = (
            "server_ssl" if CONFIG.CERT_SOURCE in ("ssl", "ldaps", "server_ssl") else "ad_user"
        )
        return render_template("certs.html", certs=certs, certs_title_key=certs_title_key)

    @app.get("/logs")
    def view_logs():
        if not _current_user_is_admin():
            abort(403)
        filters = _collect_log_filters()
        try:
            entries = _read_audit_entries(500)
        except Exception as exc:
            logging.exception("Failed to read audit log")
            flash(f"Failed to read audit log: {exc}", "error")
            entries = []
        try:
            entries = _apply_log_filters(entries, filters)
        except Exception:
            logging.exception("Log filtering failed")
        pagination = _paginate_list(entries, default_per_page=50)
        paged_entries = pagination.pop("items")
        return render_template(
            "logs.html",
            entries=paged_entries,
            logs_pagination=pagination,
            table_page_sizes=TABLE_PAGE_SIZES,
            **filters,
        )

    @app.post("/groups/add")
    def add_group():
        name = (request.form.get("name") or "").strip()
        description = (request.form.get("description") or "").strip()
        _set_audit_context(action="groups.add", target=name)
        if not name:
            flash("Group name is required.", "error")
            _set_audit_result(False)
            return redirect(url_for("index"))
        try:
            if CONFIG.USER_SOURCE == "ad":
                ldap_client = _get_ldap_client()
                ldap_client.add_group(name=name, description=description or None)
                flash(f"Group '{name}' created.", "success")
            else:
                flash("Group management is disabled. Set USER_SOURCE=ad.", "error")
        except (LdapError,) as e:
            _set_audit_result(False)
            _set_audit_context(error=str(e))
            flash(f"Failed to create group: {e}", "error")
        return redirect(url_for("view_groups"))

    @app.post("/groups/update/<name>")
    def update_group(name: str):
        description = request.form.get("description")
        member_add = (request.form.get("member_add") or "").strip()
        member_remove = (request.form.get("member_remove") or "").strip()
        _set_audit_context(action="groups.update", target=name)
        if description is not None:
            _set_audit_context(description=description)
        if member_add:
            _set_audit_context(member_add=member_add)
        if member_remove:
            _set_audit_context(member_remove=member_remove)
        try:
            if CONFIG.USER_SOURCE == "ad":
                ldap_client = _get_ldap_client()
                # Update description if provided (including empty string to clear)
                if description is not None:
                    ldap_client.update_group(name=name, description=description)
                if member_add:
                    ldap_client.group_add_user(group_name=name, user_name=member_add)
                if member_remove:
                    ldap_client.group_remove_user(group_name=name, user_name=member_remove)
                flash(f"Group '{name}' updated.", "success")
            else:
                flash("Group management is disabled. Set USER_SOURCE=ad.", "error")
        except (LdapError,) as e:
            _set_audit_result(False)
            _set_audit_context(error=str(e))
            flash(f"Failed to update group '{name}': {e}", "error")
        return redirect(url_for("view_groups"))

    @app.post("/groups/delete/<name>")
    def delete_group(name: str):
        _set_audit_context(action="groups.delete", target=name)
        try:
            if CONFIG.USER_SOURCE == "ad":
                ldap_client = _get_ldap_client()
                ldap_client.remove_group(name)
                flash(f"Group '{name}' deleted.", "success")
            else:
                flash("Group management is disabled. Set USER_SOURCE=ad.", "error")
        except (LdapError,) as e:
            _set_audit_result(False)
            _set_audit_context(error=str(e))
            flash(f"Failed to delete group '{name}': {e}", "error")
        return redirect(url_for("view_groups"))

    @app.post("/users/add")
    def add_user():
        name = (request.form.get("name") or "").strip()
        password = (request.form.get("password") or "").strip()
        description = (request.form.get("description") or "").strip()
        enabled = request.form.get("enabled") == "on"
        _set_audit_context(action="users.add", target=name, enabled=enabled)
        if not name or not password:
            flash("Name and password are required.", "error")
            _set_audit_result(False)
            return redirect(url_for("view_users"))
        try:
            if CONFIG.USER_SOURCE == "ad":
                ldap_client = _get_ldap_client()
                ldap_client.add_user(name=name, password=password, description=description, enabled=enabled)
                flash(f"User '{name}' created.", "success")
            else:
                flash("Local user management is disabled. Set USER_SOURCE=ad.", "error")
        except (LdapError,) as e:
            logging.exception("Create user failed")
            _set_audit_result(False)
            _set_audit_context(error=str(e))
            flash(f"Failed to create user: {e}", "error")
        return redirect(url_for("view_users"))

    @app.post("/users/update/<name>")
    def update_user(name: str):
        new_name = (request.form.get("new_name") or "").strip()
        email = (request.form.get("email") or "").strip()
        description = request.form.get("description")
        password = request.form.get("password") or None
        enabled_bool = "enabled" in request.form
        user_dn = (request.form.get("user_dn") or "").strip() or None
        group_members = request.form.get("group_members")
        group_members_original = request.form.get("group_members_original")
        _set_audit_context(action="users.update", target=name)
        if new_name and new_name != name:
            _set_audit_context(new_name=new_name)
        if email:
            _set_audit_context(email=email)
        if description is not None:
            _set_audit_context(description=description)
        if password:
            _set_audit_context(password_reset=True)
        _set_audit_context(enabled=enabled_bool)

        def _parse_groups(raw: str | None) -> List[str]:
            if not raw:
                return []
            cleaned: List[str] = []
            for segment in raw.replace("\r", "\n").split("\n"):
                for token in segment.split(","):
                    value = token.strip()
                    if value:
                        cleaned.append(value)
            return cleaned

        try:
            if CONFIG.USER_SOURCE == "ad":
                ldap_client = _get_ldap_client()
                updated_name = ldap_client.update_user(
                    name=name,
                    dn=user_dn,
                    new_name=new_name if new_name and new_name != name else None,
                    description=description,
                    password=password,
                    enabled=enabled_bool,
                    email=email,
                )
                if group_members is not None and group_members_original is not None:
                    desired_groups = _parse_groups(group_members)
                    original_groups = _parse_groups(group_members_original)
                    desired_map = {g.lower(): g for g in desired_groups}
                    original_map = {g.lower(): g for g in original_groups}
                    to_add = [desired_map[key] for key in desired_map.keys() - original_map.keys()]
                    to_remove = [original_map[key] for key in original_map.keys() - desired_map.keys()]
                    _set_audit_context(groups_added=len(to_add), groups_removed=len(to_remove))
                    for group_name in to_add:
                        ldap_client.group_add_user(group_name=group_name, user_name=updated_name)
                    for group_name in to_remove:
                        ldap_client.group_remove_user(group_name=group_name, user_name=updated_name)
                flash(f"User '{updated_name}' updated.", "success")
            else:
                flash("Local user management is disabled. Set USER_SOURCE=ad.", "error")
        except (LdapError,) as e:
            logging.exception("Update user failed")
            _set_audit_result(False)
            _set_audit_context(error=str(e))
            flash(f"Failed to update user '{name}': {e}", "error")
        return redirect(url_for("view_users"))

    @app.post("/users/delete/<name>")
    def delete_user(name: str):
        _set_audit_context(action="users.delete", target=name)
        try:
            if CONFIG.USER_SOURCE == "ad":
                ldap_client = _get_ldap_client()
                ldap_client.remove_user(name)
                flash(f"User '{name}' deleted.", "success")
            else:
                flash("Local user management is disabled. Set USER_SOURCE=ad.", "error")
        except (LdapError,) as e:
            logging.exception("Delete user failed")
            _set_audit_result(False)
            _set_audit_context(error=str(e))
            flash(f"Failed to delete user '{name}': {e}", "error")
        return redirect(url_for("view_users"))

    return app


app = create_app()

if __name__ == "__main__":
    # For production, run with a WSGI server (gunicorn, waitress, etc.)
    login_url = "http://127.0.0.1:5000/login"
    print(f"IAmAdmin available at {login_url}")
    app.run(host="127.0.0.1", port=5000)
