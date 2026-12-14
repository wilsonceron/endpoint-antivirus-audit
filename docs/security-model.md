# Security model

- No embedded credential, address or group name; environment only.
- TLS verification on by default for the management API.
- PsExec connection encrypted; audit account should be least-privilege.
- Audit CSV contains hostnames and versions, no passwords.
