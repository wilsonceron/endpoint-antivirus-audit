# Code reference


## class `HostResult`


## `ping_machine(host: str, timeout: int=3)`

Ping a host and estimate the OS from the TTL.


## `parse_software_output(output: str)`

Parse the PowerShell JSON listing of installed programs.


## `classify_software(software_list: list[dict])`

Detect network agent and antivirus, with versions.


## `search_software_remote(ip: str, username: str, password: str, software_name: str)`

List installed programs matching a name, via PsExec + PowerShell.


## `check_host(name: str, username: str, password: str, ping=ping_machine, search=search_software_remote)`

Full check for one host: ping, OS estimate, agent/antivirus.


## `write_audit_csv(path: Path, results: list[HostResult])`

Write the audit CSV.


## class `ManagementClient`

Thin wrapper over the vendor management API (KlAkOAPI).

The vendor package is not redistributed; install it from the
vendor and set KSC_URL, KSC_PORT, KSC_USER, KSC_PASSWORD.


### `ManagementClient.connect(self)`


### `ManagementClient.scan_host(self, host_id: str, task_id: str)`

Add a host to an existing scan task and run it now.

Uses Tasks.AddHostToTask + Tasks.RunTask from the vendor API;
progress can be followed with GetTaskStatistics.


### `ManagementClient.scan_status(self, task_id: str)`


## `main(argv: list[str] | None=None)`
