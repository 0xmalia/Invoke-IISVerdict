# Invoke-IISVerdict

PowerShell script for **triage** (detection), **patch verification** and **optional remediation** of three December 2026 IIS / .NET flaws, on any Windows server hosting IIS (web server, Exchange, SharePoint, WSUS, RD Web Access…).

| Flaw | Component | Fix |
|---|---|---|
| **NemesIIS** – CVE-2026-142748 | .NET Framework / ASP.NET runtime compilation | .NET update of December 8, 2026 |
| **CVE-2026-105519** | IIS: access bypass through path / query | Out-of-band Windows update of December 10, 2026 (also includes the iis2bleed fix, **but not** the .NET fix) |
| **iis2bleed** – CVE-2026-145705 | HTTP.sys: range (`Range`) over-read | Windows cumulative update of December 8, 2026 (Windows Server 2019 / 2022 / 2025 only) |

> Both updates (.NET **and** Windows) are required, and a **server reboot** is needed (recycling a pool or running `iisreset` is not enough).

---

## ⚠️ Warnings

- **Community tool, not official.** It is neither produced nor validated by Microsoft. The reference builds in the script come from public bulletins at the time of writing: **verify them with Microsoft** before relying on them.
- **An "OK" result is not proof that a server is clean.** Logs may be incomplete or purged, the `Range` header is not logged by default, and code running inside `w3wp.exe` can read keys without leaving any HTTP trace. The script reports these limits; read them.
- **The remediation options modify the server** (see below). `-IsolateIfCompromised` stops IIS: **on Exchange, this stops mail flow.**
- No secret is displayed: `ValidationKey` / `DecryptionKey` values are never written in clear text in the output.

---

## What the script checks

| # | Check | Flaw(s) |
|---|---|---|
| 1a | .NET patch installed (by OS and .NET version, using build and file versions) | 142748 |
| 1b | IIS / Windows patch installed (OS build, hotpatch included) | 105519, 145705 |
| 1c | Reboot performed after the patches (CBS, Windows Update, `PendingFileRenameOperations`, servicing events) | all |
| 2b | IIS access-bypass requests in the logs (cookieless `(X(`, traversal `/..`, `%2e%2e`, `web.config` served with a 200…) | 105519 |
| 2 | NemesIIS exploitation requests in IIS / HTTPERR logs | 142748 |
| 2c | Log retention and fields (IIS, HTTPERR, Exchange HttpProxy) | – |
| 3 | Reads of `ValidationKey` / `DecryptionKey` / `MachineKeySection` with HTTP 200 | 142748 |
| 4 | ASP.NET compilation artifacts (`.vb`, `App_Web_*.dll`) | 142748 |
| 5 | Webshells in web directories (content, spoofed names, file-manager signatures, webshell audit log) | all |
| 5b | Recent sensitive files (scripts, binaries, archives, certificates, config), hidden files included | all |
| 6 | Suspicious child processes of `w3wp.exe` (event 4688) with time correlation | 142748 |
| 7 | Persistence (`DeviceHealth` scheduled task) | 142748 |
| 8 | Suspicious local accounts and services | 142748 |
| 9 | `machineKey` audit in `web.config` files (values masked) | 142748 |
| 10 | ViewState validation errors (event 1309) | 142748 |
| 11 | Remediation actions performed | – |
| 12 | Additional IOCs per flaw (Defender, `w3wp` crashes, `0x3B` / `0x12E` bugchecks, Exchange transport agents, Defender exclusions…) | all |
| 12b | **Sources by IP address**: requests, HTTP 200, HTTP codes, first and last request | all |

Each IOC is attached to the flaw it relates to, with its confidence (High / Medium / Low), its first and last timestamps and its number of occurrences.

### Points to note

- **Log coverage**: if the IIS logs do not cover the whole analysis period, a yellow warning is displayed **before category 3**. Statuses are not changed; the absence of traces is then not conclusive.
- **iis2bleed**: detected through the `Range` header (when logged) and through the correlation "404 on an 8.3 short name followed by a 206 to the same IP within 10 minutes".
- **Estimated compromise time**: displayed in local time **and** UTC, with an "at the latest" note when the available logs do not go back far enough.
- **Exchange**: the client IP seen in the logs may be that of a load balancer; in that case category 12b will group them together.

---

## Prerequisites

- Windows PowerShell 5.1 (main target) **run as administrator** (`#Requires -RunAsAdministrator`).
- Remote audit: **WinRM** enabled on the targets and administrative rights.
- `-DiscoverAD`: `ActiveDirectory` module (RSAT) or, failing that, a native LDAP query.
- For process hunting (check 6): process-creation auditing (event 4688) must be enabled; otherwise the script reports it as a limitation.

---

## Usage

```powershell
# Audit the local server (read-only)
.\Invoke-IISVerdict.ps1

# Several servers, JSON output
.\Invoke-IISVerdict.ps1 -ComputerName srv-web01, srv-web02 -Json

# List from a file, with CSV export
.\Invoke-IISVerdict.ps1 -ComputerName (Get-Content .\servers.txt) -ExportCsv -ReportRoot D:\Reports\IISVerdict

# Automatic discovery in AD (name patterns are mandatory)
.\Invoke-IISVerdict.ps1 -DiscoverAD -NamePatterns "SRV-WEB*", "*EXCH*" -Json

# Custom analysis period
.\Invoke-IISVerdict.ps1 -StartDate 2026-12-08 -ArtifactStartDate 2026-12-08

# Guaranteed audit-only (no modification, no evidence collection)
.\Invoke-IISVerdict.ps1 -ComputerName srv-web01 -Remediate -WhatIf
```

### Parameters

| Parameter | Description |
|---|---|
| `-ComputerName` | Servers to audit. Default: the local server. |
| `-DiscoverAD` | Discovers enabled AD computers whose name matches `-NamePatterns` (required with this option). |
| `-NamePatterns` | Name patterns (wildcards allowed) for `-DiscoverAD`. **No default value.** |
| `-StartDate` | Start of the log and event analysis. Default: `2026-12-01`. |
| `-ArtifactStartDate` | Start of the artifact hunt (files, processes, accounts, services). Default: `2026-12-02`. |
| `-Json` | JSON output only (no progress messages). |
| `-ExportCsv` | Exports detailed reports as CSV (`;` separator). |
| `-ReportRoot` | Folder for the CSV exports and retrieved evidence. |
| `-Credential` | WinRM credentials. |
| `-ThrottleLimit` | Number of servers audited in parallel (1 to 64, default 16). |
| `-MaxDetailsPerCategory` | Cap on detailed entries returned per category (default 500). |
| `-Remediate` (alias `-RemediateKeys`) | **Enables remediation** (see below). |
| `-Quarantine` | Quarantines **only the detected webshells** (high confidence) into `-EvidenceRoot`, renamed with `.malware`, without any other remediation. Implied by `-Remediate`. |
| `-SharedFarm` | With `-Remediate`: generates a single key pair applied to all servers of a web farm. |
| `-IsolateIfCompromised` | Stops IIS (`iisreset /stop`) on any server assessed as COMPROMISED. |
| `-NoEvidence` | Disables automatic evidence collection. |
| `-RetrieveEvidence` | Copies the evidence archive to `-ReportRoot` (the remote copy is kept). |
| `-EvidenceRoot` | Evidence and quarantine folder on each server (default `C:\IR`). |
| `-EvidenceMaxMB` | Maximum size of files copied into the archive (default 500). |
| `-WhatIf` | Forces audit-only: no remediation, no evidence collection, no IIS stop. |

---

## Verdicts

| Verdict | Meaning |
|---|---|
| `OK` | No indicator, patches present and server rebooted. **Read it together with the log coverage warning.** |
| `DETECTED` | Attempts, non-conclusive IOCs, or a missing patch or reboot. To be analyzed. |
| `COMPROMISED` | At least one proof: webshell, compilation artifact, suspicious child process, persistence, key read with HTTP 200, or conclusive IOC. |

The recommended action is displayed for each server.

---

## Remediation and evidence

### Evidence collection (default on a COMPROMISED server)

A timestamped ZIP archive is created in `C:\IR`: logs, event logs (`.evtx`), artifacts, webshells (renamed), configuration, system snapshot and a **SHA256 manifest** (a `.sha256` file next to the ZIP). Files that could not be collected are listed in `FILES_NOT_COLLECTED.txt`. Collection happens **before** any remediation.

### With `-Remediate`

- **Webshell quarantine** (also available alone with `-Quarantine`): creates `C:\IR` (Administrators and SYSTEM access only) if needed, moves the detected webshells (only those) and appends the **`.malware`** extension, with a CSV manifest including SHA256.
- **`DeviceHealth` task**: exported, then disabled.
- **`machineKey` regeneration** (AES-256 / HMACSHA256) in `web.config` files, **only** if the patches are installed and the server has rebooted; previous keys are backed up under `C:\IR\KeyBackups_*`.

### Exchange special case

**Key rotation is not supported by Microsoft's product teams on Exchange.** On an Exchange server whose keys may have been read, the script **does not rotate anything** and recommends **reinstalling the server**. Keep the exported artifacts: they are your evidence.

> Deleting `HKLM\SOFTWARE\Microsoft\ASP.NET\<version>\AutoGenKeys` is not a substitute for reinstalling: it only changes auto-generated keys, and only at the next restart of the pools.

---

## Output

- **Console**: one line per check, colored by status, the 12b IP table, IOCs sorted by confidence.
- **JSON** (`-Json`): one object per server with all statuses, `DetectedIocs`, `SourcesByIP`, `LogDiagnostics`, `ServerTimeZone`, `EstimatedCompromiseTime`, etc.
- **CSV** (`-ExportCsv`): fleet summary, HTTP logs, ASP.NET compilation, webshells, processes, persistence, `machineKey` audit, ViewState errors, IOCs per flaw, quarantine, sources by IP, log diagnostics, recent sensitive files.

---

## Known limitations

- IIS does not log the `Range` header by default: iis2bleed detection is then **partial** (404/206 correlation only).
- CVE-2026-105519 leaves **no trace on disk** and no public IOC is known to date; detection relies on request patterns.
- A POST whose body is not logged (key, payload) escapes log analysis.
- Log retention conditions everything: checks 2, 2b and 3 only hold for the period actually covered.

---

## Best practices

1. Apply **both** patches, then **reboot**.
2. Audit read-only before any remediation.
3. Preserve logs and evidence before touching the server.
4. Recover missing logs (backups, SIEM, reverse proxy, WAF, EDR) if coverage is incomplete.
5. On Exchange, schedule the reboot in a maintenance window (server maintenance mode, DAG).

---

## License

Distributed under the [MIT](LICENSE) license. You may use, modify and fork this tool freely, without warranty of any kind: you remain responsible for its use on your systems.

## Contributing

Test feedback from real environments, false positives and additional IOCs are welcome through *issues*.
