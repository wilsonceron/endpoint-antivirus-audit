# Usage

Audit a host list (one host per line), credentials from the environment:

```bash
export AUDIT_USER=... AUDIT_PASSWORD=...
python3 src/audit.py audit --hosts hosts.txt --threads 50
```

Trigger a scan on one host:

```bash
export KSC_URL=https://ksc.example.org KSC_USER=... KSC_PASSWORD=...
python3 src/audit.py scan <host-id> --task <scan-task-id>
```

The Kaspersky KlAkOAPI package is obtained from Kaspersky and is not
redistributed in this repository. The scan path is implemented
against the documented API surface and unit-tested with fakes; it was
not exercised against a live server in this public version.
