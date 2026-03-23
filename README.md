# IAmAdmin Dashboard

## Overview

- Flask web application for managing Active Directory users and groups.
- LDAP-backed data: users, groups, and published TLS certificates.
- `.env` configuration (see `1.env.sample`) keeps secrets outside the repository.

## Security & Infrastructure

- Requires Active Directory reachable via LDAP/LDAPS.
- Use a service account with sufficient privileges for user/group operations.
- LDAPS (636) is mandatory for password changes; LDAP (389) allows read-only operations.
- Never commit real secrets: copy `1.env.sample` to `1.env`, fill in credentials locally, and keep `1.env` untracked.
- Every user must authenticate through the dashboard before accessing any route. Credentials are verified directly against AD and may optionally be restricted to a specific admin group (`ADMIN_GROUP_NAME`).
- All state-changing requests carry a per-session CSRF token, so any custom integration must include the hidden `csrf_token` field.

### Configuration notes

- `SECRET_KEY` is now required; the app will fail to start if it is missing.
- LDAPS defaults to port 636 with certificate validation enabled. Override only if you fully control the transport.
- File imports are capped via `IMPORT_MAX_BYTES` (default 2 MiB). Oversized or unsupported files are rejected before parsing.
- Automatic group creation during imports is disabled unless `ALLOW_AUTO_GROUP_CREATE=true`.

## Environment Setup

1. Duplicate `1.env.sample` to `1.env` and update values.
2. Install dependencies: `pip install -r requirements.txt`.
3. Run the app: `python app.py`.
4. Browse to http://localhost:5000/.

## Certificate Management

- The dashboard fetches certificates from the domain controller (either via `userCertificate` or the LDAPS endpoint).
- Table columns include issuer, subject alternative names (SANs), expiration, and SHA-1/SHA-256 fingerprints.
- Typical certificate options for a domain controller:
  - Domain Controller Authentication (Kerberos) certificate from an internal Microsoft CA.
  - Web Server certificate (SAN includes DC hostname/FQDN) issued by the internal CA.
  - Third-party public certificate if clients require public trust.
- To install a certificate on the DC:
  1. Request or issue a template-based certificate (Domain Controller or Web Server) including DNS SANs.
  2. Import the certificate into the Local Computer\Personal store.
  3. Enable LDAPS by restarting Active Directory Domain Services or rebooting the DC.
  4. Verify via `ldp.exe` or the dashboard health check.

## Data Management

- Users and groups tables support filtering, inline editing, creation, and deletion.
- Export buttons provide JSON and Excel versions of the currently visible rows.
- Import forms accept JSON or Excel in the same shape as the exports. Missing users/groups are created (with a random password if one is not supplied for a new user).
- Provide the CSRF token if you script calls to the POST endpoints (the UI does this automatically).

## Health Check

- On startup the app tests LDAPS reachability, bind success, and certificate expiration.
- The current status appears in the header of every page.
- Errors are logged and summarized for quick diagnosis.

## Notes

- For production, run behind a WSGI server (gunicorn/waitress) and a reverse proxy.
- Ensure a solid backup plan for AD before bulk modifications.
- Additional automation (e.g., scheduled imports) can be added by reusing the import/export endpoints.

