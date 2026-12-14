# Endpoint Antivirus Audit

Audits Kaspersky antivirus coverage across Windows endpoints and
triggers on-demand scans, through the Kaspersky Security Center API.

The problem it solves: machines appear in the Kaspersky Security
Center console without the network agent or the antivirus actually
installed, so coverage on paper is not coverage in fact. This tool
checks each machine itself, in parallel, and records the result.

![Architecture](assets/architecture.png)

## What it does

- Pings each host and estimates the OS from the TTL
- On Windows machines, lists installed programs via PsExec +
  PowerShell registry query, detecting the Kaspersky network agent
  and Kaspersky Endpoint Security, with versions
- Writes an audit CSV with coverage per host
- Moves covered hosts to the managed group for policy enforcement
- `scan` command: adds one host to an existing scan task and runs it
  immediately through the Kaspersky Security Center API

Originally written in 2025 for internal infrastructure; this public
version is cleaned and genericized. No credential, address or group
name is embedded: configuration comes from the environment.

- [Usage](usage.md)
- [Security model](security-model.md)
- [Code reference](api.md)
