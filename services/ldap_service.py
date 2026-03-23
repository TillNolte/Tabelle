import ssl
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from ldap3 import (
    Connection,
    ALL,
    Server,
    Tls,
    NTLM,
    SIMPLE,
    MODIFY_REPLACE,
    MODIFY_DELETE,
    MODIFY_ADD,
    SUBTREE,
    BASE,
)
from ldap3.utils.conv import escape_filter_chars
from cryptography import x509
from cryptography.hazmat.primitives import hashes


class LdapError(Exception):
    pass


def _filetime_to_iso(ft: Optional[str]) -> Optional[str]:
    try:
        if not ft:
            return None
        val = int(ft)
        if val == 0:
            return None
        epoch_start = datetime(1601, 1, 1)
        dt = epoch_start + timedelta(microseconds=val / 10)
        return dt.isoformat(timespec="seconds")
    except Exception:
        return None


def _first_attr(d: Dict[str, Any], key: str, default: Optional[str] = "") -> Optional[str]:
    v = d.get(key)
    if isinstance(v, list):
        return v[0] if v else default
    return v if v is not None else default


def _escape_dn_value(value: str) -> str:
    """
    Escape a DN attribute value according to RFC 4514.
    Handles leading/trailing spaces, leading '#', and special characters
    such as comma, plus, double-quote, backslash, <, >, ;, and =.
    """
    if value is None:
        return ""
    s = str(value)
    specials = {',', '+', '"', '\\', '<', '>', ';', '='}
    out = []
    for ch in s:
        if ch in specials:
            out.append('\\' + ch)
        else:
            out.append(ch)
    res = ''.join(out)
    # Escape leading space or '#'
    if res and (res[0] == ' ' or res[0] == '#'):
        res = '\\' + res[0] + res[1:]
    # Escape trailing space
    if res.endswith(' '):
        res = res[:-1] + '\\ '
    return res


def _cn_from_dn(dn: Optional[str]) -> str:
    """
    Extract a friendly CN from a full DN. Falls back to the DN if no CN= part
    is found. Performs a minimal unescape of backslash-escaped characters.
    """
    try:
        if not dn:
            return ""
        parts = [p.strip() for p in str(dn).split(",")]
        for p in parts:
            if p.lower().startswith("cn="):
                val = p[3:]
                # Minimal unescape: turn sequences like '\,' into ','
                out: List[str] = []
                i = 0
                while i < len(val):
                    ch = val[i]
                    if ch == "\\" and i + 1 < len(val):
                        i += 1
                        out.append(val[i])
                    else:
                        out.append(ch)
                    i += 1
                return "".join(out)
        return str(dn)
    except Exception:
        return str(dn or "")


def _extract_sans(cert: x509.Certificate) -> List[str]:
    names: List[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for entry in ext.value:
            try:
                value = getattr(entry, "value", entry)
                names.append(str(value))
            except Exception:
                names.append(str(entry))
    except x509.ExtensionNotFound:
        pass
    except Exception:
        pass
    return names


@dataclass
class LdapSettings:
    host: str
    port: int = 389
    use_ssl: bool = False
    validate_cert: bool = True
    auth: str = "NTLM"  # or SIMPLE
    user: str = ""
    password: str = ""
    base_dn: str = ""
    users_ou_dn: Optional[str] = None
    domain: Optional[str] = None  # for userPrincipalName construction


class LdapService:
    def __init__(self, cfg: LdapSettings) -> None:
        if cfg.use_ssl:
            tls = Tls(validate=ssl.CERT_REQUIRED if cfg.validate_cert else ssl.CERT_NONE)
        else:
            tls = None
        self._use_ssl = bool(cfg.use_ssl)
        self.server = Server(cfg.host, port=cfg.port, use_ssl=cfg.use_ssl, get_info=ALL, tls=tls)
        auth_method = NTLM if cfg.auth.upper() == "NTLM" else SIMPLE
        self.conn = Connection(self.server, user=cfg.user, password=cfg.password, authentication=auth_method, auto_bind=False)
        if not self.conn.bind():
            raise LdapError(f"LDAP bind failed: {self.conn.last_error or self.conn.result}")
        self.base_dn = cfg.base_dn
        self.users_ou_dn = cfg.users_ou_dn or cfg.base_dn
        self.domain = cfg.domain

    def close(self) -> None:
        try:
            if self.conn:
                self.conn.unbind()
        except Exception:
            pass

    # -------- Helpers --------
    def _ldap_error_detail(self, prefix: str = "") -> str:
        r = self.conn.result or {}
        parts = []
        if prefix:
            parts.append(prefix)
        desc = r.get("description") or ""
        msg = r.get("message") or ""
        diag = r.get("diagnosticMessage") or ""
        if desc:
            parts.append(desc)
        if msg:
            parts.append(msg)
        if diag and diag not in msg:
            parts.append(diag)
        return ": ".join([p for p in parts if p]).strip() or str(r)

    def _password_failure_hint(self) -> str:
        r = self.conn.result or {}
        desc = (r.get("description") or "").lower()
        diag = (r.get("message") or "") + " " + (r.get("diagnosticMessage") or "")
        diag_low = diag.lower()
        hints = []
        if "unwilling" in desc:
            hints.append("Ensure LDAPS (use_ssl=true) is enabled.")
        if "constraint" in diag_low or "0000052d" in diag_low:
            hints.append("Password may not meet domain complexity/history/min length.")
        if "stronger" in diag_low or "confidentiality" in diag_low:
            hints.append("Server requires SSL/TLS for password operations.")
        return " ".join(hints)

    def _user_dn_for_name(self, name: str) -> Optional[str]:
        def _search(bases: List[str], flt: str) -> Optional[str]:
            for base in bases:
                if not base:
                    continue
                if self.conn.search(
                    search_base=base,
                    search_filter=flt,
                    attributes=["distinguishedName"],
                    search_scope=SUBTREE,
                ):
                    if len(self.conn.entries) > 0:
                        return str(self.conn.entries[0].distinguishedName)
            return None

        safe = escape_filter_chars(name)
        bases: List[str] = []
        if self.users_ou_dn:
            bases.append(self.users_ou_dn)
        if self.base_dn and (not self.users_ou_dn or self.base_dn.lower() != self.users_ou_dn.lower()):
            bases.append(self.base_dn)

        primary = f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={safe}))"
        dn = _search(bases, primary)
        if dn:
            return dn

        alt_filters = [
            f"(&(objectCategory=person)(objectClass=user)(cn={safe}))",
            f"(&(objectCategory=person)(objectClass=user)(displayName={safe}))",
        ]
        for alt in alt_filters:
            dn = _search(bases, alt)
            if dn:
                return dn
        return None

    def _sanitize_upn_local(self, value: str) -> str:
        text = (value or "").strip()
        if not text:
            return ""
        allowed: List[str] = []
        for ch in text:
            if ch.isalnum():
                allowed.append(ch)
            elif ch in ".-_":
                allowed.append(ch)
            elif ch == " ":
                allowed.append(".")
            # Skip everything else (including '@')
        cleaned = "".join(allowed).strip(".-")
        if not cleaned:
            cleaned = "".join(ch for ch in text if ch.isalnum())
        return cleaned

    def _normalize_upn(self, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        text = str(value).strip()
        if not text or "@" not in text:
            return None
        local, domain = text.split("@", 1)
        local_clean = self._sanitize_upn_local(local)
        domain_clean = domain.strip()
        if not local_clean or not domain_clean:
            return None
        return f"{local_clean}@{domain_clean}"

    def _upn_for_name(self, name: str) -> Optional[str]:
        domain_part: Optional[str] = None
        if self.domain:
            domain_part = self.domain
        else:
            parts = []
            for seg in self.base_dn.split(','):
                seg = seg.strip()
                if seg.upper().startswith('DC='):
                    parts.append(seg[3:])
            if parts:
                domain_part = ".".join(parts)
        if not domain_part:
            return None
        local_part = self._sanitize_upn_local(name)
        if not local_part:
            return None
        return f"{local_part}@{domain_part}"

    def _preferred_upn(self, name: str, email: Optional[str], explicit: Optional[str] = None) -> Optional[str]:
        candidate = self._normalize_upn(explicit)
        if candidate:
            return candidate
        email_val = self._normalize_upn(email)
        if email_val:
            return email_val
        return self._upn_for_name(name)

    # -------- Queries --------
    def list_users(self) -> List[Dict[str, Any]]:
        """Return all AD users across the directory (paged)."""
        flt = "(&(objectCategory=person)(objectClass=user)(!(objectClass=computer)))"
        attrs = [
            "cn",
            "distinguishedName",
            "sAMAccountName",
            "userPrincipalName",
            "description",
            "userAccountControl",
            "lastLogonTimestamp",
            "whenCreated",
            "whenChanged",
            "mail",
            "displayName",
            "memberOf",
        ]
        results: List[Dict[str, Any]] = []
        # Use base_dn with SUBTREE scope to include all OUs/containers.
        for entry in self.conn.extend.standard.paged_search(
            search_base=self.base_dn,
            search_filter=flt,
            search_scope=SUBTREE,
            attributes=attrs,
            paged_size=1000,
            generator=True,
        ):
            if entry.get("type") != "searchResEntry":
                continue
            d = entry.get("attributes", {}) or {}
            raw_uac = d.get("userAccountControl")
            if isinstance(raw_uac, list):
                raw_uac = raw_uac[0] if raw_uac else 512
            try:
                uac = int(raw_uac) if raw_uac is not None else 512
            except Exception:
                uac = 512
            disabled = bool(uac & 0x2)

            name = _first_attr(d, "sAMAccountName") or _first_attr(d, "cn") or ""
            description = _first_attr(d, "description") or ""
            last_logon = _filetime_to_iso(_first_attr(d, "lastLogonTimestamp", None))
            email = _first_attr(d, "mail") or ""

            # Groups (friendly CNs from memberOf DNs)
            raw_groups = d.get("memberOf")
            if raw_groups is None:
                groups_list: List[str] = []
                groups_dns: List[str] = []
            elif isinstance(raw_groups, list):
                groups_dns = [str(x) for x in raw_groups if isinstance(x, (str, bytes))]
                groups_list = [_cn_from_dn(x if isinstance(x, str) else x.decode(errors="ignore")) for x in raw_groups]
            else:
                groups_dns = [str(raw_groups)]
                groups_list = [_cn_from_dn(str(raw_groups))]

            results.append({
                "Name": name,
                "DN": _first_attr(d, "distinguishedName") or "",
                "Enabled": not disabled,
                "Description": description,
                "LastLogon": last_logon,
                "Email": email,
                "Groups": groups_list,
                "GroupDNs": groups_dns,
            })
        return results

    # -------- Group helpers & management --------
    def _group_dn_for_name(self, name: str) -> Optional[str]:
        safe = escape_filter_chars(name)
        flt = f"(&(objectCategory=group)(objectClass=group)(cn={safe}))"
        if not self.conn.search(self.base_dn, flt, attributes=["distinguishedName"], search_scope=SUBTREE):
            return None
        if len(self.conn.entries) == 0:
            return None
        return str(self.conn.entries[0].distinguishedName)

    def user_in_group(self, user_name: str, group_name: str) -> bool:
        """Return True when the provided user is a direct member of the group."""
        udn = self._user_dn_for_name(user_name)
        gdn = self._group_dn_for_name(group_name)
        if not udn or not gdn:
            return False
        try:
            return bool(self.conn.compare(gdn, "member", udn))
        except Exception:
            return False

    def add_group(self, name: str, description: Optional[str] = None, parent_dn: Optional[str] = None) -> None:
        cn = _escape_dn_value(name)
        container = parent_dn or self.users_ou_dn or self.base_dn
        dn = f"CN={cn},{container}"
        attrs: Dict[str, Any] = {
            "objectClass": ["top", "group"],
            "cn": name,
            "sAMAccountName": name,
            # Global security group: 0x80000002 (signed int appears negative in AD UIs)
            "groupType": -2147483646,
        }
        if description:
            attrs["description"] = description
        if not self.conn.add(dn, attributes=attrs):
            raise LdapError(self._ldap_error_detail("Create group failed"))

    def update_group(self, name: str, description: Optional[str] = None) -> None:
        dn = self._group_dn_for_name(name)
        if not dn:
            raise LdapError(f"Group '{name}' not found")
        changes: Dict[str, Any] = {}
        if description is not None:
            if description == "":
                changes["description"] = [(MODIFY_DELETE, [])]
            else:
                changes["description"] = [(MODIFY_REPLACE, [description])]
        if not changes:
            return
        if not self.conn.modify(dn, changes):
            raise LdapError(self._ldap_error_detail("Update group failed"))

    def remove_group(self, name: str) -> None:
        dn = self._group_dn_for_name(name)
        if not dn:
            raise LdapError(f"Group '{name}' not found")
        if not self.conn.delete(dn):
            raise LdapError(self._ldap_error_detail("Delete group failed"))

    def group_add_user(self, group_name: str, user_name: str) -> None:
        gdn = self._group_dn_for_name(group_name)
        if not gdn:
            raise LdapError(f"Group '{group_name}' not found")
        udn = self._user_dn_for_name(user_name)
        if not udn:
            raise LdapError(f"User '{user_name}' not found")
        if not self.conn.modify(gdn, {"member": [(MODIFY_ADD, [udn])]}):
            raise LdapError(self._ldap_error_detail("Add member failed"))

    def group_remove_user(self, group_name: str, user_name: str) -> None:
        gdn = self._group_dn_for_name(group_name)
        if not gdn:
            raise LdapError(f"Group '{group_name}' not found")
        udn = self._user_dn_for_name(user_name)
        if not udn:
            raise LdapError(f"User '{user_name}' not found")
        if not self.conn.modify(gdn, {"member": [(MODIFY_DELETE, [udn])]}):
            raise LdapError(self._ldap_error_detail("Remove member failed"))

    def list_groups(self, user_dns_filter: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
        """Return all AD groups and (optionally filtered) user members.

        When user_dns_filter is provided, only include members whose DN
        is in that set (i.e., actual user objects). Otherwise, include
        all member DNs as friendly CNs (may include nested groups/computers).
        """
        flt = "(&(objectCategory=group)(objectClass=group))"
        attrs = [
            "cn",
            "description",
            "distinguishedName",
            "member",
        ]
        results: List[Dict[str, Any]] = []
        for entry in self.conn.extend.standard.paged_search(
            search_base=self.base_dn,
            search_filter=flt,
            search_scope=SUBTREE,
            attributes=attrs,
            paged_size=1000,
            generator=True,
        ):
            if entry.get("type") != "searchResEntry":
                continue
            d = entry.get("attributes", {}) or {}
            gname = _first_attr(d, "cn") or ""
            gdesc = _first_attr(d, "description") or ""
            raw_members = d.get("member")
            members: List[str] = []
            if raw_members is None:
                members = []
            elif isinstance(raw_members, list):
                for dn in raw_members:
                    try:
                        sdn = dn if isinstance(dn, str) else str(dn)
                    except Exception:
                        sdn = ""
                    if not sdn:
                        continue
                    if user_dns_filter is not None and sdn not in user_dns_filter:
                        continue
                    members.append(_cn_from_dn(sdn))
            else:
                sdn = raw_members if isinstance(raw_members, str) else str(raw_members)
                if not user_dns_filter or sdn in user_dns_filter:
                    members.append(_cn_from_dn(sdn))

            # Skip groups with zero users (after filtering)
            if not members:
                continue

            results.append({
                "Name": gname,
                "Description": gdesc,
                "Users": sorted(members, key=lambda x: x.lower()),
            })
        # Sort groups by name for stable display
        results.sort(key=lambda g: g.get("Name", "").lower())
        return results

    # -------- User management --------
    def _user_account_control(self, dn: str) -> int:
        if not self.conn.search(dn, "(objectClass=*)", search_scope=BASE, attributes=["userAccountControl"]):
            raise LdapError(self._ldap_error_detail(f"Failed to read userAccountControl for {dn}"))
        entry = self.conn.entries[0]
        try:
            return int(entry.userAccountControl.value)
        except Exception:
            return 512

    def _set_user_enabled(self, dn: str, enabled: bool) -> None:
        current = self._user_account_control(dn)
        if enabled:
            new_value = current & ~0x2
        else:
            new_value = current | 0x2
        if new_value != current:
            if not self.conn.modify(dn, {"userAccountControl": [(MODIFY_REPLACE, [new_value])]}):
                raise LdapError(self._ldap_error_detail("Set enabled state failed"))

    def add_user(
        self,
        name: str,
        password: str,
        description: Optional[str] = None,
        enabled: bool = True,
        email: Optional[str] = None,
        user_principal_name: Optional[str] = None,
    ) -> None:
        cn = _escape_dn_value(name)
        container = self.users_ou_dn or self.base_dn
        dn = f"CN={cn},{container}"
        email_clean = (email or "").strip()
        upn = self._preferred_upn(name, email_clean or None, user_principal_name)
        uac = 512  # NORMAL_ACCOUNT
        if not enabled:
            uac |= 0x2
        attrs: Dict[str, Any] = {
            "objectClass": ["top", "person", "organizationalPerson", "user"],
            "cn": name,
            "sAMAccountName": name,
            "userAccountControl": uac,
        }
        if upn:
            attrs["userPrincipalName"] = upn
        if description:
            attrs["description"] = description
        if email_clean:
            attrs["mail"] = email_clean
        if not self.conn.add(dn, attributes=attrs):
            raise LdapError(self._ldap_error_detail("Create user failed"))
        if password:
            if not self.conn.extend.microsoft.modify_password(dn, new_password=password):
                raise LdapError(self._ldap_error_detail("Set password failed") + " " + self._password_failure_hint())
        if enabled:
            # Ensure account is enabled after password set (AD may require enabling step)
            self._set_user_enabled(dn, True)

    def update_user(
        self,
        name: str,
        dn: Optional[str] = None,
        new_name: Optional[str] = None,
        description: Optional[str] = None,
        password: Optional[str] = None,
        enabled: Optional[bool] = None,
        email: Optional[str] = None,
        user_principal_name: Optional[str] = None,
    ) -> str:
        dn = dn or self._user_dn_for_name(name)
        if not dn:
            raise LdapError(f"User '{name}' not found")
        current_dn = dn
        current_name = name
        parent_dn = dn.split(",", 1)[1] if "," in dn else self.base_dn

        existing_attrs: Dict[str, Any] = {}
        try:
            if self.conn.search(
                current_dn,
                "(objectClass=*)",
                search_scope=BASE,
                attributes=["description", "mail", "userPrincipalName"],
            ):
                existing_attrs = self.conn.entries[0].entry_attributes_as_dict
        except Exception:
            existing_attrs = {}

        def _has_attr(attr: str) -> bool:
            val = existing_attrs.get(attr)
            if val is None:
                return False
            if isinstance(val, list):
                return any(str(v or "").strip() != "" for v in val)
            return str(val or "").strip() != ""

        changes: Dict[str, Any] = {}

        normalized_email = None if email is None else str(email or "").strip()
        explicit_upn_provided = user_principal_name is not None
        normalized_explicit_upn = self._normalize_upn(user_principal_name) if explicit_upn_provided else None

        def _sync_upn(candidate: Optional[str], allow_delete_without_explicit: bool = False) -> None:
            target = normalized_explicit_upn if explicit_upn_provided else candidate
            if target:
                changes["userPrincipalName"] = [(MODIFY_REPLACE, [target])]
            elif explicit_upn_provided or allow_delete_without_explicit:
                changes["userPrincipalName"] = [(MODIFY_DELETE, [])]

        if new_name and new_name != name:
            new_cn = _escape_dn_value(new_name)
            new_rdn = f"CN={new_cn}"
            if not self.conn.modify_dn(current_dn, new_rdn, delete_old_dn=True):
                raise LdapError(self._ldap_error_detail(f"Rename user '{name}' failed"))
            current_dn = f"{new_rdn},{parent_dn}"
            current_name = new_name
            changes["sAMAccountName"] = [(MODIFY_REPLACE, [new_name])]
            upn = self._preferred_upn(new_name, normalized_email if normalized_email else None)
            _sync_upn(upn, allow_delete_without_explicit=True)
            changes["displayName"] = [(MODIFY_REPLACE, [new_name])]
            changes["cn"] = [(MODIFY_REPLACE, [new_name])]

        if description is not None:
            if description == "":
                if _has_attr("description"):
                    changes["description"] = [(MODIFY_DELETE, [])]
            else:
                changes["description"] = [(MODIFY_REPLACE, [description])]

        if email is not None:
            if normalized_email:
                changes["mail"] = [(MODIFY_REPLACE, [normalized_email])]
                new_upn = self._preferred_upn(current_name, normalized_email)
                _sync_upn(new_upn, allow_delete_without_explicit=True)
            else:
                if _has_attr("mail"):
                    changes["mail"] = [(MODIFY_DELETE, [])]
                fallback_upn = self._preferred_upn(current_name, None)
                _sync_upn(fallback_upn, allow_delete_without_explicit=True)

        if user_principal_name is not None and "userPrincipalName" not in changes:
            fallback_upn = self._preferred_upn(current_name, normalized_email)
            _sync_upn(fallback_upn, allow_delete_without_explicit=True)

        if changes:
            if not self.conn.modify(current_dn, changes):
                raise LdapError(self._ldap_error_detail("Update user failed"))

        if password:
            if not self.conn.extend.microsoft.modify_password(current_dn, new_password=password):
                raise LdapError(self._ldap_error_detail("Set password failed") + " " + self._password_failure_hint())

        if enabled is not None:
            self._set_user_enabled(current_dn, enabled)

        return current_name

    def remove_user(self, name: str) -> None:
        dn = self._user_dn_for_name(name)
        if not dn:
            raise LdapError(f"User '{name}' not found")
        if not self.conn.delete(dn):
            raise LdapError(self._ldap_error_detail("Delete user failed"))

    # -------- Certificates from AD (computer object userCertificate) --------
    def list_machine_certs(self, name_or_fqdn: str) -> List[Dict[str, Any]]:
        """Return certificates published on a computer object's userCertificate.

        More robust lookup that supports inputs like FQDN, hostname, or LDAP URL.
        Tries dNSHostName, then CN, then sAMAccountName (with trailing '$').
        Also handles both 'userCertificate' and 'userCertificate;binary' forms.
        """
        raw = (name_or_fqdn or "").strip()
        # Strip schema, path and port if present (e.g., ldaps://host:636)
        if "://" in raw:
            raw = raw.split("://", 1)[1]
        raw = raw.split("/", 1)[0]
        host = raw.split(":", 1)[0]
        short = host.split(".", 1)[0]

        # Unique candidate names to try
        candidates: List[str] = []
        for v in [host, short]:
            v = v.strip()
            if v and v not in candidates:
                candidates.append(v)

        attrs = [
            "distinguishedName",
            "dNSHostName",
            "cn",
            "sAMAccountName",
            "userCertificate",
            "userCertificate;binary",
        ]

        entry = None
        # 1) Try dNSHostName exact match
        for c in candidates:
            safe = escape_filter_chars(c)
            flt = f"(&(objectClass=computer)(dNSHostName={safe}))"
            if self.conn.search(self.base_dn, flt, attributes=attrs, search_scope=SUBTREE) and len(self.conn.entries) > 0:
                entry = self.conn.entries[0]
                break

        # 2) Try CN exact match if not found
        if entry is None:
            for c in candidates:
                safe = escape_filter_chars(c)
                flt = f"(&(objectClass=computer)(cn={safe}))"
                if self.conn.search(self.base_dn, flt, attributes=attrs, search_scope=SUBTREE) and len(self.conn.entries) > 0:
                    entry = self.conn.entries[0]
                    break

        # 3) Try sAMAccountName (computer accounts end with '$')
        if entry is None:
            for c in candidates:
                sam = c if c.endswith("$") else c + "$"
                safe = escape_filter_chars(sam)
                flt = f"(&(objectClass=computer)(sAMAccountName={safe}))"
                if self.conn.search(self.base_dn, flt, attributes=attrs, search_scope=SUBTREE) and len(self.conn.entries) > 0:
                    entry = self.conn.entries[0]
                    break

        if entry is None:
            return []

        d = entry.entry_attributes_as_dict

        # Gather certificates from both possible attribute representations
        raw_certs: List[Any] = []
        for key in ("userCertificate;binary", "userCertificate"):
            v = d.get(key)
            if v is None:
                continue
            if isinstance(v, list):
                raw_certs.extend(v)
            else:
                raw_certs.append(v)

        # Normalize to bytes
        cert_bytes: List[bytes] = []
        for blob in raw_certs:
            try:
                if isinstance(blob, (bytes, bytearray, memoryview)):
                    cert_bytes.append(bytes(blob))
            except Exception:
                continue

        results: List[Dict[str, Any]] = []
        for der in cert_bytes:
            try:
                cert = x509.load_der_x509_certificate(der)
                subject = cert.subject.rfc4514_string()
                issuer = cert.issuer.rfc4514_string()
                not_before = _cert_dt(cert, "not_valid_before_utc", "not_valid_before")
                not_after = _cert_dt(cert, "not_valid_after_utc", "not_valid_after")
                thumb_sha256 = cert.fingerprint(hashes.SHA256()).hex().upper()
                thumb_sha1 = cert.fingerprint(hashes.SHA1()).hex().upper()
                sans = _extract_sans(cert)
                # Friendly name from CN if present
                cn_val = d.get("cn")
                if isinstance(cn_val, list):
                    friendly = cn_val[0] if cn_val else ""
                else:
                    friendly = cn_val or ""
                results.append({
                    "Subject": subject,
                    "Issuer": issuer,
                    "NotBefore": not_before.isoformat(timespec="seconds"),
                    "NotAfter": not_after.isoformat(timespec="seconds"),
                    "FingerprintSHA256": thumb_sha256,
                    "FingerprintSHA1": thumb_sha1,
                    "Thumbprint": thumb_sha256,
                    "SANs": sans,
                    "FriendlyName": friendly,
                })
            except Exception:
                # Skip unparsable entries
                continue
        return results


def get_server_tls_certs(host: str, port: int = 636, validate: bool = True) -> List[Dict[str, Any]]:
    """Retrieve the LDAP server's TLS certificate (leaf, and chain if available).

    Returns a list of cert dicts with keys: Subject, Issuer, NotBefore, NotAfter, FingerprintSHA256,
    FingerprintSHA1, SANs, Thumbprint, FriendlyName.
    """
    if not host:
        return []

    ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
    if not validate:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    results: List[Dict[str, Any]] = []

    def _append_cert(der: bytes) -> None:
        try:
            cert = x509.load_der_x509_certificate(der)
            subject = cert.subject.rfc4514_string()
            issuer = cert.issuer.rfc4514_string()
            not_before = _cert_dt(cert, "not_valid_before_utc", "not_valid_before")
            not_after = _cert_dt(cert, "not_valid_after_utc", "not_valid_after")
            thumb_sha256 = cert.fingerprint(hashes.SHA256()).hex().upper()
            thumb_sha1 = cert.fingerprint(hashes.SHA1()).hex().upper()
            sans = _extract_sans(cert)
            results.append({
                "Subject": subject,
                "Issuer": issuer,
                "NotBefore": not_before.isoformat(timespec="seconds"),
                "NotAfter": not_after.isoformat(timespec="seconds"),
                "FingerprintSHA256": thumb_sha256,
                "FingerprintSHA1": thumb_sha1,
                    "Thumbprint": thumb_sha256,
                "SANs": sans,
                "FriendlyName": host,
            })
        except Exception:
            pass

    try:
        with socket.create_connection((host, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                # Leaf certificate
                leaf = ssock.getpeercert(binary_form=True)
                if leaf:
                    _append_cert(leaf)
                # Attempt to retrieve chain if supported (Python 3.11+)
                try:
                    chain = getattr(ssock, "getpeercertchain", None)
                    if chain:
                        for c in chain():
                            if isinstance(c, (bytes, bytearray, memoryview)):
                                _append_cert(bytes(c))
                except Exception:
                    pass
    except Exception:
        # Network/SSL failure: return what we have (possibly empty)
        return results

    return results

def _cert_dt(cert: x509.Certificate, utc_attr: str, naive_attr: str) -> datetime:
    """Return timezone-aware datetime for cert validity."""
    value_utc = getattr(cert, utc_attr, None)
    if value_utc is not None:
        return value_utc
    value = getattr(cert, naive_attr)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value
