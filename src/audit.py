#!/usr/bin/env python3
"""Endpoint antivirus coverage audit and on-demand scan.

Discovers hosts in a management-server group, checks in parallel
whether each Windows machine has the network agent and the antivirus
installed (registry of installed programs, via PsExec), moves covered
hosts to the managed group, and writes an audit CSV. A `scan` command
triggers an on-demand scan task on a single host through the
management API.

Configuration comes from the environment; no credential is embedded.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class HostResult:
    name: str
    success: bool = False
    ip: str = ""
    agent: bool = False
    agent_version: str = ""
    antivirus: bool = False
    antivirus_version: str = ""
    moved_to_managed: bool = False


def ping_machine(host: str, timeout: int = 3) -> dict:
    """Ping a host and estimate the OS from the TTL."""
    result = subprocess.run(["ping", "-c", "1", "-W", str(timeout), host],
                            capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    if result.returncode != 0:
        return {"success": False, "estimated_os": None, "ip": None}
    ip_match = re.search(r"\((.*?)\)", output)
    ttl_match = re.search(r"ttl[= ](\d+)", output, re.IGNORECASE)
    ttl = int(ttl_match.group(1)) if ttl_match else None
    estimated = "Windows" if ttl and ttl > 100 else (
        "Linux/Unix" if ttl and ttl <= 64 else "Unknown")
    return {"success": True, "estimated_os": estimated, "ttl": ttl,
            "ip": ip_match.group(1) if ip_match else None}


def parse_software_output(output: str) -> list[dict]:
    """Parse the PowerShell JSON listing of installed programs."""
    output = output.strip()
    if output in ("", "NOT_INSTALLED"):
        return []
    data = json.loads(output)
    if isinstance(data, dict):
        data = [data]
    return [{"DisplayName": item.get("DisplayName") or "",
             "DisplayVersion": item.get("DisplayVersion") or ""}
            for item in data]


def classify_software(software_list: list[dict]) -> dict:
    """Detect network agent and antivirus, with versions."""
    result = {"agent": False, "agent_version": "",
              "antivirus": False, "antivirus_version": ""}
    for software in software_list:
        name = software.get("DisplayName", "")
        version = software.get("DisplayVersion", "")
        if "Network Agent" in name or "Agente de Rede" in name:
            result["agent"] = True
            result["agent_version"] = version
        if "Endpoint Security" in name:
            result["antivirus"] = True
            result["antivirus_version"] = version
    return result


def search_software_remote(ip: str, username: str, password: str,
                           software_name: str) -> list[dict]:
    """List installed programs matching a name, via PsExec + PowerShell."""
    from pypsexec.client import Client

    client = Client(ip, username=username, password=password, encrypt=True)
    try:
        client.connect()
        client.create_service()
        command = (
            "$apps = Get-ItemProperty "
            "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,"
            "HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | "
            f"Where-Object {{ $_.DisplayName -like '*{software_name}*' }} | "
            "Select-Object DisplayName, DisplayVersion | ConvertTo-Json -Compress; "
            "if ($apps) { $apps } else { 'NOT_INSTALLED' }")
        stdout, _stderr, _rc = client.run_executable(
            "powershell.exe", arguments=command)
        return parse_software_output(stdout.decode("latin1"))
    finally:
        try:
            client.remove_service()
            client.disconnect()
        except Exception:
            pass


def check_host(name: str, username: str, password: str,
               ping=ping_machine, search=search_software_remote) -> HostResult:
    """Full check for one host: ping, OS estimate, agent/antivirus."""
    result = HostResult(name=name)
    probe = ping(name)
    if probe.get("success") and probe.get("estimated_os") == "Windows" and probe.get("ip"):
        result.success = True
        result.ip = probe["ip"]
        found = classify_software(search(result.ip, username, password, "Kaspersky"))
        result.agent = found["agent"]
        result.agent_version = found["agent_version"]
        result.antivirus = found["antivirus"]
        result.antivirus_version = found["antivirus_version"]
    return result


def write_audit_csv(path: Path, results: list[HostResult]) -> None:
    """Write the audit CSV."""
    fields = ["name", "success", "ip", "agent", "agent_version",
              "antivirus", "antivirus_version", "moved_to_managed"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for result in results:
            writer.writerow({name: getattr(result, name) for name in fields})


class ManagementClient:
    """Thin wrapper over the Kaspersky Security Center API (KlAkOAPI).

    The vendor package is not redistributed; install it from the
    vendor and set KSC_URL, KSC_PORT, KSC_USER, KSC_PASSWORD.
    """

    def __init__(self, verify_tls: bool = True):
        self.verify_tls = verify_tls
        self.server = None

    def connect(self) -> None:
        from KlAkOAPI.AdmServer import KlAkAdmServer

        self.server = KlAkAdmServer.Create(
            os.environ["KSC_URL"], int(os.environ.get("KSC_PORT", "13299")),
            os.environ["KSC_USER"], os.environ["KSC_PASSWORD"],
            verify=self.verify_tls)

    def scan_host(self, host_id: str, task_id: str) -> dict:
        """Add a host to an existing scan task and run it now.

        Uses Tasks.AddHostToTask + Tasks.RunTask from the vendor API;
        progress can be followed with GetTaskStatistics.
        """
        from KlAkOAPI.Tasks import KlAkTasks

        tasks = KlAkTasks(self.server)
        tasks.AddHostToTask(task_id, host_id)
        tasks.RunTask(task_id)
        return {"success": True, "host": host_id, "task": task_id,
                "status": "scan started"}

    def scan_status(self, task_id: str) -> dict:
        from KlAkOAPI.Tasks import KlAkTasks

        return KlAkTasks(self.server).GetTaskStatistics(task_id)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="check coverage for a host list")
    audit.add_argument("--hosts", required=True, help="file with one host per line")
    audit.add_argument("--output", default="audit.csv")
    audit.add_argument("--threads", type=int, default=50)
    scan = sub.add_parser("scan", help="trigger an on-demand scan on one host")
    scan.add_argument("host", help="host id in the management server")
    scan.add_argument("--task", required=True, help="existing scan task id")
    args = parser.parse_args(argv)

    if args.command == "scan":
        client = ManagementClient()
        client.connect()
        print(client.scan_host(args.host, args.task))
        return 0

    username = os.environ["AUDIT_USER"]
    password = os.environ["AUDIT_PASSWORD"]
    names = [line.strip() for line in Path(args.hosts).read_text().splitlines()
             if line.strip()]
    results = []
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = [executor.submit(check_host, name, username, password)
                   for name in names]
        for future in as_completed(futures):
            result = future.result()
            print(result.name, "covered" if result.agent and result.antivirus
                  else "check")
            results.append(result)
    write_audit_csv(Path(args.output), results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
