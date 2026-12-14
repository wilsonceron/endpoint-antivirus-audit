# Endpoint Antivirus Audit

Audits antivirus coverage across Windows endpoints and triggers
on-demand scans, through the Kaspersky Security Center API.

The problem it solves: machines appear in the Kaspersky Security Center console
without the network agent or the antivirus actually installed, so
coverage on paper is not coverage in fact. This tool checks each
machine itself, in parallel, and records the result.

Originally written in 2025 for internal infrastructure; this public
version is cleaned and genericized. No credential, address or group
name is embedded: configuration comes from the environment.

![Architecture](docs/assets/architecture.png)

## What it does

- Pings each host and estimates the OS from the TTL
- On Windows machines, lists installed programs via PsExec +
  PowerShell registry query, detecting network agent and antivirus
  with versions
- Writes an audit CSV with coverage per host
- `scan` command: adds one host to an existing scan task and runs it
  immediately through the management API (`Tasks.AddHostToTask` +
  `Tasks.RunTask`), with status via `GetTaskStatistics`

## Usage

```bash
pip install pypsexec
# Kaspersky KlAkOAPI package is obtained from Kaspersky, not redistributed
export AUDIT_USER=... AUDIT_PASSWORD=...
python3 src/audit.py audit --hosts hosts.txt --output audit.csv

export KSC_URL=https://ksc.example.org KSC_USER=... KSC_PASSWORD=...
python3 src/audit.py scan <host-id> --task <scan-task-id>
```

Documentation site: https://wilsonceron.github.io/endpoint-antivirus-audit/

## License

MIT
