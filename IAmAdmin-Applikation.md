## Task: IAmAdmin Dashboard

A web application that supports you in your daily work as an IT specialist in system integration and saves you time. The application is called "IAmAdmin," can be used within a modern browser, and provides secure access to functions for managing the Windows domain.

### Preliminary Work

- [x] A working domain controller
- [x] Visual Studio Code
- [x] Python 3
- [x] A functional script for reading and exporting users and groups
- [x] Connection data is stored in a `.env` file
- [x] A GitHub account
- [x] Set up a private repository, place the script there, and integrate it into Visual Studio Code
- `.env` files **do not** belong in the repository; only a dummy file, e.g., `dev-.env`, should be used

### Basic Functions

- [x] Web application (backend + frontend) – Python / Flask
- [x] Secure connection to the domain controller
- [x] Identify certificate types available on the domain controller to secure communication
- [x] Set up a certificate on the domain controller
- [x] Display certificate information
  - [x] Issuer
  - [x] SANs
  - [x] Expiration
  - [x] Fingerprints
- [x] Function check at server startup (backend)
  - Is LDAPS reachable?
  - Bind OK?
  - Certificate expiration?
- [x] Application authentication via LDAP
  - Any administrator can log in
- [x] Output of all domain users to an HTML table
- [x] Output of all domain groups to an HTML table
- [x] Filtering and searching options in HTML tables
- [x] Create/edit/delete users (data + group membership)
- [x] Create/edit/delete domain groups (data + user membership)
- [x] Export of domain users and domain groups to Excel / JSON (visible columns only)
- [x] Import from JSON / Excel

### Advanced Features

- [x] Application login
  - Administrators have full access
  - Regular users have read-only access
- [x] Audit log for all write operations
  - Who: logged-in user who triggered the action
  - What: every write operation
  - How: LDAP change + HTTP metadata (user, endpoint, payload hash, success/failure)
- [x] Log viewer (server log) with filter & search
- [ ] Notifications
  - Account lockout
  - Certificate expiration < 30 days
- [ ] Password self-service (users change their own AD password, includes complexity check)

### Additional Features

- [ ] Network scanner
  - Options to identify devices on the network
  - Which devices are on the domain (**no access to school network**)
  - When devices were last online
  - Information to display:
    - Operating system
    - Associated user
    - IP address
    - MAC address
    - Computer name
- [ ] RSS reader (add/remove feeds)
- [ ] Overtime management
