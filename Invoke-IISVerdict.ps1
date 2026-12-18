#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Triage, patch verification, post-exploitation hunting and optional remediation for three December 2026 IIS / .NET flaws:
    NemesIIS (CVE-2026-142748, .NET), the IIS access bypass (CVE-2026-105519) and iis2bleed (CVE-2026-145705, HTTP.sys).

.DESCRIPTION
    Invoke-IISVerdict.ps1 is a universal detection and incident-response tool for any IIS / ASP.NET architecture
    (standard web server, Microsoft Exchange, SharePoint, WSUS, RD Web Access). It checks, per server:
    - patch levels according to the detected OS and .NET version, and whether the server rebooted after patching;
    - IIS / HTTPERR logs (exploitation requests, key-theft requests, bypass requests, iis2bleed patterns);
    - post-exploitation artifacts (ASP.NET compilation files, webshells, w3wp.exe child processes, persistence);
    - machineKey exposure, ViewState errors and additional IOCs, each tagged with the flaw it relates to;
    - the source IP addresses involved, with first and last request times.
    It can optionally discover servers in Active Directory (-DiscoverAD), audit many servers in parallel over WinRM,
    return a compact JSON report (-Json), export detailed CSV files (-ExportCsv), collect forensic evidence on a
    compromised server, and remediate (-Remediate).

    [JSON OUTPUT (-Json)]
    With -Json, all console progress messages are suppressed and the script only returns a valid JSON document with the
    per-server summary (all checks, global verdict, server role and estimated compromise time). Detailed artifact tables
    remain available through -ExportCsv.

    [ACTIVE DIRECTORY DISCOVERY (-DiscoverAD)]
    With -DiscoverAD (and -NamePatterns), the script queries Active Directory (ActiveDirectory module, or a native LDAP
    query through [adsisearcher] when RSAT is not installed) and audits every enabled computer whose name matches one
    of the patterns.

    [MEMORY AND PERFORMANCE]
    - IIS/HTTPERR logs are read in large blocks with a single .NET regular expression; PowerShell only processes the lines retained.
    - Detailed artifacts returned over WinRM are capped (-MaxDetailsPerCategory, default 500).
    - Remote servers are audited in parallel (-ThrottleLimit).

.PARAMETER ComputerName
    Hostnames or IP addresses of the IIS servers to audit. A text file can be passed with (Get-Content .\servers.txt).
    Default: the local server, unless -DiscoverAD is used alone.

.PARAMETER DiscoverAD
    Discovers enabled computer accounts in Active Directory whose name matches -NamePatterns (required with -DiscoverAD).

.PARAMETER NamePatterns
    Name patterns (wildcards allowed) used with -DiscoverAD. Required with -DiscoverAD, no default value.
    Example: -NamePatterns "SRV-WEB*", "*EXCH*"

.PARAMETER StartDate
    Start date for the analysis of IIS/HTTPERR logs and ViewState events. Default: 2026-12-01.

.PARAMETER ArtifactStartDate
    Start date for the artifact hunt (files, processes, accounts, services). Default: 2026-12-02.

.PARAMETER Json
    Outputs only a valid JSON document with the per-server summary.

.PARAMETER ExportCsv
    Exports detailed reports and artifacts as CSV files (';' separator). Without this switch, no file is written to disk by the report.

.PARAMETER ReportRoot
    Folder where the consolidated CSV files are saved (only used with -ExportCsv).
    Default: the current user's desktop (Desktop\IISVerdict_Fleet_YYYYMMDD_HHmmss).

.PARAMETER Credential
    Optional PSCredential used to authenticate to remote servers over WinRM.

.PARAMETER Remediate
    (alias: -RemediateKeys) Enables remediation:
    - webshell quarantine: creates C:\IR if needed, moves the webshells there and appends the .malware extension (CSV manifest with SHA256; also available alone with -Quarantine);
    - export, then disabling, of the DeviceHealth scheduled task;
    - regeneration of machineKey values (AES-256 / HMACSHA256) in web.config files, only once the patches are installed and the server has rebooted;
      the previous values are backed up under C:\IR\KeyBackups_*.
    Exchange: key rotation is NOT supported by Microsoft. An Exchange server whose keys were read must be reinstalled.

.PARAMETER Quarantine
    Quarantines the detected webshells only (high confidence: webshell content or signatures), without any other remediation:
    the files are moved to the evidence folder (C:\IR by default) and renamed with the .malware extension.
    Implied by -Remediate. Evidence is collected first. Ignored with -WhatIf.

.PARAMETER NoEvidence
    Disables automatic evidence collection. By default, a COMPROMISED server gets a timestamped ZIP archive
    (logs, evtx, artifacts, system snapshot, SHA256 manifest) in -EvidenceRoot.

.PARAMETER RetrieveEvidence
    Copies the evidence archive from the remote server to -ReportRoot (the remote copy is kept).

.PARAMETER EvidenceRoot
    Evidence and quarantine folder on each server. Default: C:\IR (Administrators and SYSTEM access only).

.PARAMETER EvidenceMaxMB
    Maximum size of files copied into the evidence archive. Default: 500.

.PARAMETER SharedFarm
    Use together with -Remediate. Generates a single AES-256 / HMACSHA256 key pair and applies it identically
    to all servers of a web farm.

.PARAMETER IsolateIfCompromised
    Emergency containment: immediately stops IIS (iisreset /stop) on any server whose global verdict is COMPROMISED.
    Warning: on Exchange this stops mail flow.

.PARAMETER ThrottleLimit
    Maximum number of remote servers audited in parallel over WinRM. Default: 16.

.PARAMETER MaxDetailsPerCategory
    Maximum number of detailed entries returned per category over WinRM, to avoid OutOfMemoryException. Default: 500.

.EXAMPLE
    .\Invoke-IISVerdict.ps1 -ComputerName srv-web01, srv-web02 -Json
    -> Audits two servers and outputs only the summary as JSON.

.EXAMPLE
    .\Invoke-IISVerdict.ps1 -DiscoverAD -NamePatterns "SRV-WEB*", "*EXCH*" -ExportCsv
    -> Discovers matching servers in Active Directory, audits them and exports detailed CSV files.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$ComputerName,
    [switch]$DiscoverAD,
    [string[]]$NamePatterns,
    [datetime]$StartDate = "2026-12-01",
    [datetime]$ArtifactStartDate = "2026-12-02",
    [switch]$Json,
    [switch]$ExportCsv,
    [string]$ReportRoot = "$env:USERPROFILE\Desktop\IISVerdict_Fleet_$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [pscredential]$Credential,
    [Alias('RemediateKeys')]
    [switch]$Remediate,
    [switch]$Quarantine,
    [switch]$NoEvidence,
    [switch]$RetrieveEvidence,
    [string]$EvidenceRoot = "C:\IR",
    [int]$EvidenceMaxMB = 500,
    [switch]$SharedFarm,
    [switch]$IsolateIfCompromised,
    [int]$MaxDetailsPerCategory = 500,
    [ValidateRange(1, 64)]
    [int]$ThrottleLimit = 16
)

# =========================================================
# DYNAMIC SERVER DISCOVERY (AD / LDAP) AND TARGET LIST
# =========================================================
$TargetServers = [System.Collections.Generic.List[string]]::new()

if ($ComputerName) {
    foreach ($C in $ComputerName) {
        if ($C -and $C.Trim() -ne "") { $TargetServers.Add($C.Trim()) }
    }
}

if ($DiscoverAD) {
    if (-not $NamePatterns -or @($NamePatterns | Where-Object { $_ -and $_.Trim() }).Count -eq 0) {
        throw "-DiscoverAD requires -NamePatterns (no default value). Example: -NamePatterns SRV-WEB*, *EXCH*"
    }
    if (-not $Json) {
        Write-Host "Searching Active Directory for servers ($($NamePatterns -join ', '))..." -ForegroundColor Cyan
    }
    $DiscoveredList = [System.Collections.Generic.List[string]]::new()

    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    if (Get-Module ActiveDirectory) {
        try {
            $ADComputers = Get-ADComputer -Filter 'Enabled -eq $true' -Properties OperatingSystem, DNSHostName -ErrorAction Stop | Where-Object {
                $Name = $_.Name
                $Match = $false
                foreach ($Pat in $NamePatterns) {
                    if ($Name -like $Pat) { $Match = $true; break }
                }
                $Match
            }
            foreach ($CompObj in $ADComputers) {
                $TargetHost = if ($CompObj.DNSHostName) { $CompObj.DNSHostName } else { $CompObj.Name }
                $DiscoveredList.Add($TargetHost)
            }
        } catch {
            if (-not $Json) {
                Write-Warning "Get-ADComputer query failed: $($_.Exception.Message). Falling back to a native LDAP query..."
            }
        }
    }

    if ($DiscoveredList.Count -eq 0) {
        try {
            $LdapFilters = foreach ($Pat in $NamePatterns) { "(name=$Pat)" }
            $CombinedFilter = "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|$($LdapFilters -join '')))"
            $Searcher = [adsisearcher]$CombinedFilter
            $Searcher.PageSize = 1000
            [void]$Searcher.PropertiesToLoad.Add("dnshostname")
            [void]$Searcher.PropertiesToLoad.Add("name")

            $ResultsAD = $Searcher.FindAll()
            foreach ($Item in $ResultsAD) {
                $DnsName = if ($Item.Properties["dnshostname"].Count -gt 0) { [string]$Item.Properties["dnshostname"][0] } else { [string]$Item.Properties["name"][0] }
                if ($DnsName) { $DiscoveredList.Add($DnsName) }
            }
            $ResultsAD.Dispose()
        } catch {
            if (-not $Json) {
                Write-Warning "Unable to query Active Directory over LDAP: $($_.Exception.Message)"
            }
        }
    }

    if ($DiscoveredList.Count -gt 0) {
        if (-not $Json) {
            Write-Host " -> $($DiscoveredList.Count) server(s) discovered in Active Directory:" -ForegroundColor Green
        }
        $DiscoveredList | Sort-Object -Unique | ForEach-Object {
            if (-not $Json) { Write-Host "    * $_" -ForegroundColor Gray }
            $TargetServers.Add($_)
        }
    } else {
        if (-not $Json) {
            Write-Warning "No enabled server matching the patterns ($($NamePatterns -join ', ')) was found in AD."
        }
    }
}

if ($TargetServers.Count -eq 0) {
    if ($DiscoverAD) {
        if ($Json) {
            @() | ConvertTo-Json
        } else {
            Write-Warning "Script stopped: no target server found."
        }
        exit
    }
    $TargetServers.Add($env:COMPUTERNAME)
}

$FinalServerList = $TargetServers | Select-Object -Unique | Sort-Object

# =========================================================
# SHARED KEY GENERATION WHEN FARM MODE IS ENABLED
# =========================================================
$SharedKeysPair = $null
if ($Remediate -and $SharedFarm) {
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $DecBytes = New-Object byte[] 32; $Rng.GetBytes($DecBytes)
    $ValBytes = New-Object byte[] 64; $Rng.GetBytes($ValBytes)
    $Rng.Dispose()
    $SharedKeysPair = [PSCustomObject]@{
        ValidationKey = ([System.BitConverter]::ToString($ValBytes) -replace '-', '')
        DecryptionKey = ([System.BitConverter]::ToString($DecBytes) -replace '-', '')
    }
}

# =========================================================
# SCRIPT BLOCK EXECUTED ON EACH TARGET SERVER (LOW MEMORY FOOTPRINT)
# =========================================================
$DefScriptBlock = {
    param(
        [datetime]$StartDate,
        [bool]$DoRemediateKeys,
        [bool]$UseSharedFarm,
        [PSCustomObject]$SharedKeys,
        [bool]$DoIsolate,
        [int]$MaxDetails,
        [datetime]$ArtifactStartDate,
        [bool]$DoEvidence,
        [string]$EvRoot,
        [int]$EvMaxMB,
        [bool]$DoQuarantine
    )
    $ErrorActionPreference = "SilentlyContinue"

    function New-KeyPair {
        $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $DecBytes = New-Object byte[] 32; $Rng.GetBytes($DecBytes)
        $ValBytes = New-Object byte[] 64; $Rng.GetBytes($ValBytes)
        $Rng.Dispose()
        return [PSCustomObject]@{
            ValidationKey = ([System.BitConverter]::ToString($ValBytes) -replace '-', '')
            DecryptionKey = ([System.BitConverter]::ToString($DecBytes) -replace '-', '')
        }
    }

    # Block reading: a single .NET regex scans each block (NextMatch, linear); PowerShell only processes the lines retained
    function Get-CandidateLine {
        param([string]$Path, [regex]$Regex)
        $Fs = $null; $Sr = $null
        try {
            $Fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $Sr = [System.IO.StreamReader]::new($Fs)
            $Buf = New-Object char[] 4194304
            $Carry = ""
            $Eof = $false
            while (-not $Eof) {
                $N = $Sr.Read($Buf, 0, $Buf.Length)
                if ($N -gt 0) {
                    $Text = $Carry + [string]::new($Buf, 0, $N)
                    $Cut = $Text.LastIndexOf([char]10)
                    if ($Cut -lt 0) { $Carry = $Text; continue }
                    $Chunk = $Text.Substring(0, $Cut)
                    $Carry = $Text.Substring($Cut + 1)
                } else {
                    $Eof = $true
                    if ($Carry.Length -eq 0) { break }
                    $Chunk = $Carry; $Carry = ""
                }
                $LastEnd = -1
                $M = $Regex.Match($Chunk)
                while ($M.Success) {
                    if ($M.Index -gt $LastEnd) {
                        $Ls = $Chunk.LastIndexOf([char]10, $M.Index) + 1
                        $Le = $Chunk.IndexOf([char]10, $M.Index)
                        if ($Le -lt 0) { $Le = $Chunk.Length }
                        $Chunk.Substring($Ls, $Le - $Ls).TrimEnd([char]13)
                        $LastEnd = $Le
                    }
                    $M = $M.NextMatch()
                }
            }
        } finally {
            if ($Sr) { $Sr.Dispose() }
            if ($Fs) { $Fs.Dispose() }
        }
    }

    function New-IRFolder {
        param([string]$Path)
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -ItemType Directory -Path $Path -Force | Out-Null
            & icacls.exe $Path /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null
        }
    }

    function Backup-ConfigFile {
        param([string]$Path, [string]$Stamp)
        New-IRFolder $EvRoot
        $Dir = Join-Path $EvRoot "KeyBackups_$($env:COMPUTERNAME)_$Stamp"
        if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
        $Safe = ($Path -replace '[:\\/]', '_')
        Copy-Item -LiteralPath $Path -Destination (Join-Path $Dir "$Safe.bak") -Force
    }

    function Test-WebShellContent {
        param($File)
        $R = [PSCustomObject]@{ Confidence = "Medium"; Reason = "Web file created or modified since the start date"; SHA256 = "" }
        if ($File.Name -match '(?i)^aspnet_[a-z_]*\.(aspx|ashx|asmx)$|^(shell|cmd|up|upload|wso|b374k|c99|r57|filemanager|fm)\d*\.(aspx|ashx|asp)$') {
            $R.Reason = "File name typical of a webshell or imitating an ASP.NET/Exchange component"
        }
        if ($File.Length -gt 5MB) { return $R }
        try {
            $Txt = [System.IO.File]::ReadAllText($File.FullName)
            if ($Txt -match 'STEALTH_KEY|ADMIN_PASSWORD_HASH|ALLOW_ALL_DRIVES|STEALTH_ALLOW_LOCALHOST|\.filemanager-audit\.log') {
                $R.Confidence = "High"
                $R.Reason = "Webshell file manager (marker $($Matches[0]))"
                try { $R.SHA256 = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
            } elseif ($Txt -match '(?i)Process\.Start|ProcessStartInfo|WScript\.Shell|cmd\.exe|powershell(\.exe)?\s|FromBase64String|Assembly\.Load|Activator\.CreateInstance|certutil|Response\.Write\(\s*(Request|Server\.)|eval\s*\(\s*Request|Execute\s*\(\s*Request|X509Store|X509ContentType') {
                $R.Confidence = "High"
                $R.Reason = "Webshell-like content ($($Matches[0].Trim()))"
                try { $R.SHA256 = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
            }
        } catch {}
        return $R
    }

    $IocList = [System.Collections.Generic.List[PSObject]]::new()
    $IocIndex = @{}
    $IocState = @{ Total = 0; Proofs = 0 }
    $RangeLogged = $false
    $WebShellAll = [System.Collections.Generic.List[PSObject]]::new()
    $IpStats = @{}

    function Add-IpHit {
        param([string]$Ip, [string[]]$Flaws, [string]$Status, $Timestamp)
        if (-not $Ip -or $Ip -eq "N/A" -or $Ip -eq "-") { return }
        if (-not $IpStats.ContainsKey($Ip)) {
            $IpStats[$Ip] = [PSCustomObject]@{
                IP       = $Ip
                Flaws  = [System.Collections.Generic.HashSet[string]]::new()
                Requests = 0
                Http200  = 0
                Codes    = @{}
                First = $null
                Last = $null
            }
        }
        $S = $IpStats[$Ip]
        $S.Requests++
        foreach ($F in $Flaws) { [void]$S.Flaws.Add($F) }
        if ($Status -eq "200") { $S.Http200++ }
        if ($Status) { $S.Codes[$Status] = 1 + [int]$S.Codes[$Status] }
        if ($Timestamp -is [datetime]) {
            if ($null -eq $S.First -or $Timestamp -lt $S.First) { $S.First = $Timestamp }
            if ($null -eq $S.Last -or $Timestamp -gt $S.Last) { $S.Last = $Timestamp }
        }
    }

    function Add-Ioc {
        param([string]$Flaw, [string]$Category, [string]$Confidence, [string]$Source, $Timestamp, [string]$Description, [string]$Details = "", [bool]$Proof = $false, [string]$DedupKey = "")
        $Key = "$Flaw|$Category|$Description|$DedupKey"
        $Ts = if ($Timestamp -is [datetime]) { $Timestamp.ToString("yyyy-MM-dd HH:mm:ss") } else { "N/A" }
        if ($IocIndex.ContainsKey($Key)) {
            $E = $IocIndex[$Key]
            $E.Occurrences++
            if ($Ts -ne "N/A") { $E.LastSeen = $Ts }
            return
        }
        $IocState.Total++
        if ($Proof) {
            $IocState.Proofs++
            if ($Timestamp -is [datetime]) {
                $CompromiseTimeline.Add([PSCustomObject]@{ Timestamp = $Timestamp; Source = "IOC $Flaw : $Description" })
            }
        }
        if ($Details.Length -gt 300) { $Details = $Details.Substring(0, 300) + "..." }
        $Obj = [PSCustomObject]@{
            Server     = $env:COMPUTERNAME
            Flaw      = $Flaw
            Category   = $Category
            Confidence   = $Confidence
            Source      = $Source
            FirstSeen   = $Ts
            LastSeen   = $Ts
            Occurrences = 1
            Proof      = $Proof
            Description = $Description
            Details     = $Details
        }
        $IocIndex[$Key] = $Obj
        if ($IocList.Count -lt 400) { $IocList.Add($Obj) }
    }

    $CompromiseTimeline = [System.Collections.Generic.List[PSObject]]::new()
    $ExploitTimestampsLocal = [System.Collections.Generic.List[datetime]]::new()

    $DetectedRoles = [System.Collections.Generic.List[string]]::new()
    $IsExchange = $false
    if ((Test-Path "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15") -or (Test-Path "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v14") -or $env:ExchangeInstallPath) {
        $DetectedRoles.Add("Exchange")
        $IsExchange = $true
    }
    if (Test-Path "HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions") { $DetectedRoles.Add("SharePoint") }
    if (Test-Path "HKLM:\SOFTWARE\Microsoft\Update Services\Server\Setup") { $DetectedRoles.Add("WSUS") }
    if (Get-Service -Name "Tssdis" -ErrorAction SilentlyContinue) { $DetectedRoles.Add("RDWeb") }
    if ($DetectedRoles.Count -eq 0) { $DetectedRoles.Add("IIS Standard") }
    $RoleLabel = ($DetectedRoles -join " + ")

    $Result = [PSCustomObject]@{
        Server                   = $env:COMPUTERNAME
        ServerRole               = $RoleLabel
        StatusConnection           = "OK"
        PatchesInstalled             = $false
        KbDetails                 = "None"
        RebootedAfterPatch       = $false
        LastBootText               = $null
        LogAttempts            = 0
        KeyTheft                 = 0
        AttackerPostRequests     = 0
        CompiledVbFiles        = 0
        PotentialWebshells       = 0
        SuspiciousChildProcesses  = 0
        BenignCompilerProcesses     = 0
        MaliciousTask         = $false
        ModifiedLocalAccounts     = 0
        SuspiciousServices          = 0
        StaticKeysFound     = 0
        ViewStateErrors          = 0
        BypassRequests         = 0
        StatusIoc                 = "UNKNOWN"
        StatusSourceIps           = "UNKNOWN"
        StatusRecentFiles     = "UNKNOWN"
        StatusLogRetention            = "UNKNOWN"
        TimeZoneLabel             = ("UTC{0}{1:hh\:mm} ({2})" -f $(if ([TimeZoneInfo]::Local.BaseUtcOffset -lt [TimeSpan]::Zero) { "-" } else { "+" }), [TimeZoneInfo]::Local.BaseUtcOffset, [TimeZoneInfo]::Local.Id)
        LogWarning         = ""
        IpDetails                 = @()
        DiagLogs                  = @()
        RecentFilesDetails    = @()
        IocPerFlaw              = ""
        RecommendedAction         = ""
        EvidencePath            = "None"
        EvidenceZip               = $null
        IocDetails                = @()
        QuarantineDetails        = @()
        StatusNetPatch            = "UNKNOWN"
        StatusIisPatch            = "UNKNOWN"
        StatusReboot              = "UNKNOWN"
        StatusIisBypass           = "UNKNOWN"
        StatusAttempts          = "UNKNOWN"
        StatusKeyTheft             = "UNKNOWN"
        StatusCompilation         = "UNKNOWN"
        StatusWebshells           = "UNKNOWN"
        StatusProcesses           = "UNKNOWN"
        StatusPersistence         = "UNKNOWN"
        StatusAccountsServices     = "UNKNOWN"
        StatusMachineKey          = "UNKNOWN"
        StatusViewState           = "UNKNOWN"
        StatusRemediation         = "NOT REQUESTED"
        EstimatedCompromiseTime = "N/A"
        Verdict                   = ""
        LogsDetails               = @()
        CompilationDetails             = @()
        WebshellsDetails          = @()
        ProcessDetails              = @()
        PersistenceDetails        = @()
        MachineKeysDetails        = @()
        ViewStateDetails          = @()
    }

    # 1. Patch verification (by OS and .NET) and reboot check
    $CvKey  = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    $Build  = [int]$CvKey.CurrentBuildNumber
    $Ubr    = [int]$CvKey.UBR
    $IsServerOS = $CvKey.InstallationType -like "Server*"
    $Release = [int](Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full").Release
    $Has35   = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5").Install -eq 1
    $Net4    = if ($Release -ge 533320) { "4.8.1" } elseif ($Release -ge 528040) { "4.8" } elseif ($Release -ge 394802) { "4.7" } else { "older" }
    # Win32_QuickFixEngineering is slow: only queried when a status cannot be established from files and build
    $KbState = @{ Loaded = $false; List = @() }
    function Get-InstalledKBs {
        if (-not $KbState.Loaded) {
            $KbState.List = @((Get-CimInstance Win32_QuickFixEngineering).HotFixID)
            $KbState.Loaded = $true
        }
        return $KbState.List
    }
    $LastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $Result.LastBootText = $LastBoot.ToString("yyyy-MM-dd HH:mm:ss")

    # OS: minimum build for CVE-2026-105519 (out-of-band, 12/10) and iis2bleed (12/08); .NET: KBs and minimum versions (12/08)
    $Ref = switch ($Build) {
        14393 { @{ OS="2016"; IisUbr=9784;  IisKB="KB5143581"; BleedUbr=0;     V2="2.0.50727.8990"; KB481=$null;       KB48="KB5137295"; KB47="KB5134786" } }
        17763 { @{ OS="2019"; IisUbr=9625;  IisKB="KB5143582"; BleedUbr=9623;  V2="2.0.50727.9077"; KB481=$null;       KB48="KB5137289"; KB47="KB5137290" } }
        20348 { @{ OS="2022"; IisUbr=6019;  IisKB="KB5143584"; BleedUbr=6016;  V2="2.0.50727.9192"; KB481="KB5137284"; KB48="KB5137287"; KB47=$null } }
        26100 { @{ OS="2025"; IisUbr=34034; IisKB="KB5143580"; BleedUbr=34029; V2="2.0.50727.9192"; KB481="KB5137282"; KB48=$null;       KB47=$null } }
        default { $null }
    }
    if (-not $IsServerOS) { $Ref = $null }

    function Get-MaxNetFileVersion {
        param([version]$Min, [string]$RuntimeDir)
        $Max = $null
        $Files = foreach ($Fw in "Framework", "Framework64") {
            Get-ChildItem -Path "$env:WINDIR\Microsoft.NET\$Fw\$RuntimeDir" -Filter "*.dll" -File
        }
        foreach ($F in $Files) {
            $Vi = $F.VersionInfo
            if ($Vi.FileMajorPart -ne $Min.Major -or $Vi.FileMinorPart -ne $Min.Minor) { continue }
            if ($Min.Major -eq 2 -and $Vi.FileBuildPart -ne 50727) { continue }
            $V = [version]::new($Vi.FileMajorPart, $Vi.FileMinorPart, $Vi.FileBuildPart, $Vi.FilePrivatePart)
            if ($null -eq $Max -or $V -gt $Max) { $Max = $V }
        }
        return $Max
    }

    $NetOk = $false
    $IisOk = $false

    if (-not $Ref) {
        $Result.StatusNetPatch = "UNKNOWN (OS out of scope: build $Build.$Ubr - check MSRC)"
        $Result.StatusIisPatch = "UNKNOWN (OS out of scope: build $Build.$Ubr - check MSRC)"
    } else {
        # CVE-2026-142748: check of the .NET binaries present on disk
        $Kb4  = switch ($Net4) { "4.8.1" { $Ref.KB481 } "4.8" { $Ref.KB48 } "4.7" { $Ref.KB47 } default { $null } }
        $Min4 = switch ($Net4) { "4.8.1" { "4.8.9366.0" } "4.8" { "4.8.4813.0" } "4.7" { "4.7.4152.0" } default { $null } }
        # Server 2019 with 4.8.1 or another unpublished combination: no reference KB
        if (-not $Kb4) {
            $Result.StatusNetPatch = "UNKNOWN (Windows $($Ref.OS) + .NET $Net4 / Release $($Release) - no reference KB)"
        } else {
            $Checks = @(@{ Name = ".NET $Net4"; Min = [version]$Min4; Dir = "v4.0.30319" })
            if ($Has35) { $Checks += @{ Name = ".NET 3.5"; Min = [version]$Ref.V2; Dir = "v2.0.50727" } }
            $Ko = @(); $Infos = @()
            foreach ($C in $Checks) {
                $Found = Get-MaxNetFileVersion -Min $C.Min -RuntimeDir $C.Dir
                if ($Found -and $Found -ge $C.Min) { $Infos += "$($C.Name)=$Found" }
                else { $Ko += "$($C.Name) $(if ($Found) { $Found } else { 'not found' }) < $($C.Min)" }
            }
            if ($Ko.Count -eq 0) {
                $NetOk = $true
                $Result.StatusNetPatch = "OK (Windows $($Ref.OS) : $($Infos -join ', '))"
            } elseif ((Get-InstalledKBs) -contains $Kb4) {
                $Result.StatusNetPatch = "DETECTED ($Kb4 listed but binaries are older: $($Ko -join ', '))"
            } else {
                $Result.StatusNetPatch = "DETECTED (Install $Kb4 - $($Ko -join ', '))"
            }
        }

        # CVE-2026-105519: OS build (any later cumulative update also passes)
        $Hotpatch = $false
        if ($Build -eq 26100 -and $Ubr -lt $Ref.IisUbr) { $Hotpatch = ((Get-InstalledKBs) -contains "KB5143588") }
        if ($Ubr -ge $Ref.IisUbr -or $Hotpatch) {
            $IisOk = $true
            $Result.StatusIisPatch = "OK (Windows $($Ref.OS) build $Build.$Ubr$(if ($Hotpatch) { ', hotpatch KB5143588' }))"
        } else {
            $Bleed = if ($Ubr -lt $Ref.BleedUbr) { " - iis2bleed CVE-2026-145705 also open" } else { "" }
            $Result.StatusIisPatch = "DETECTED (Install $($Ref.IisKB): build $Build.$Ubr < $Build.$($Ref.IisUbr)$Bleed)"
        }
        $Result.KbDetails = if ($KbState.Loaded) { (@((Get-InstalledKBs) | Where-Object { $_ -in @($Kb4, $Ref.IisKB, "KB5143588") }) -join ", ") } else { "Not queried (checked through files and build)" }
    }

    # Pending reboot
    $RebootReasons = [System.Collections.Generic.List[string]]::new()
    if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") { $RebootReasons.Add("CBS") }
    if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") { $RebootReasons.Add("Windows Update") }
    $Renames = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager").PendingFileRenameOperations
    if ($Renames -match "Microsoft\.NET|inetsrv|\\assembly\\") { $RebootReasons.Add("Pending replacement of .NET/IIS files") }
    # Setup ID 4 = "reboot required before the package reaches the Installed state"
    $NeedBoot = Get-WinEvent -FilterHashtable @{LogName='Setup'; ProviderName='Microsoft-Windows-Servicing'; ID=4; StartTime=$LastBoot} -MaxEvents 1
    if ($NeedBoot) { $RebootReasons.Add("Package installed since the last boot") }

    if ($RebootReasons.Count -gt 0) {
        $Result.StatusReboot = "DETECTED (REBOOT REQUIRED: $($RebootReasons -join ', ') - last boot $($Result.LastBootText))"
    } else {
        $Result.StatusReboot = "OK (No pending reboot - last boot $($Result.LastBootText))"
    }
    $Result.PatchesInstalled = ($NetOk -and $IisOk)
    $Result.RebootedAfterPatch = ($RebootReasons.Count -eq 0)

    # 2. Universal discovery of IIS & HTTPERR directories
    $LogPaths = [System.Collections.Generic.List[string]]::new()
    $WebRoots = [System.Collections.Generic.List[string]]::new()

    $HttpErrCustom = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters" -Name "ErrorLoggingDir" -ErrorAction SilentlyContinue).ErrorLoggingDir
    if ($HttpErrCustom) {
        $LogPaths.Add([Environment]::ExpandEnvironmentVariables($HttpErrCustom))
    } else {
        $HttpErrDefault = Join-Path $env:WINDIR "System32\LogFiles\HTTPERR"
        if (Test-Path $HttpErrDefault) { $LogPaths.Add($HttpErrDefault) }
    }

    $AppHostCfg = Join-Path $env:WINDIR "System32\inetsrv\config\applicationHost.config"
    if (Test-Path $AppHostCfg) {
        [xml]$AppXml = Get-Content $AppHostCfg -ErrorAction SilentlyContinue
        if ($AppXml) {
            $DefLogDir = $AppXml.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
            if ($DefLogDir) { $LogPaths.Add([Environment]::ExpandEnvironmentVariables($DefLogDir)) }

            foreach ($SiteNode in $AppXml.configuration.'system.applicationHost'.sites.site) {
                if ($SiteNode.logFile.directory) {
                    $LogPaths.Add([Environment]::ExpandEnvironmentVariables($SiteNode.logFile.directory))
                }
                foreach ($AppNode in $SiteNode.application) {
                    foreach ($VDirNode in $AppNode.virtualDirectory) {
                        if ($VDirNode.physicalPath) {
                            $WebRoots.Add([Environment]::ExpandEnvironmentVariables($VDirNode.physicalPath))
                        }
                    }
                }
            }
        }
    }

    Import-Module WebAdministration -ErrorAction SilentlyContinue
    if (Get-Module WebAdministration) {
        $DefaultLog = (Get-WebConfigurationProperty -Filter "system.applicationHost/sites/siteDefaults/logFile" -Name "directory" -ErrorAction SilentlyContinue).Value
        if ($DefaultLog) { $LogPaths.Add([Environment]::ExpandEnvironmentVariables($DefaultLog)) }

        foreach ($Site in (Get-Website -ErrorAction SilentlyContinue)) {
            if ($Site.logFile.directory) { $LogPaths.Add([Environment]::ExpandEnvironmentVariables($Site.logFile.directory)) }
            if ($Site.physicalPath) { $WebRoots.Add([Environment]::ExpandEnvironmentVariables($Site.physicalPath)) }
        }
        foreach ($VDir in (Get-WebVirtualDirectory -ErrorAction SilentlyContinue)) {
            if ($VDir.physicalPath) { $WebRoots.Add([Environment]::ExpandEnvironmentVariables($VDir.physicalPath)) }
        }
    }

    $FallbackLog = Join-Path $env:SystemDrive "inetpub\logs\LogFiles"
    $FallbackWeb = Join-Path $env:SystemDrive "inetpub\wwwroot"
    if (Test-Path $FallbackLog) { $LogPaths.Add($FallbackLog) }
    if (Test-Path $FallbackWeb) { $WebRoots.Add($FallbackWeb) }

    if ($IsExchange -and $env:ExchangeInstallPath) {
        $ExchFrontEnd = Join-Path $env:ExchangeInstallPath "FrontEnd\HttpProxy"
        $ExchClientAccess = Join-Path $env:ExchangeInstallPath "ClientAccess"
        if (Test-Path $ExchFrontEnd) { $WebRoots.Add($ExchFrontEnd) }
        if (Test-Path $ExchClientAccess) { $WebRoots.Add($ExchClientAccess) }
    }

    $LogPaths = $LogPaths | Select-Object -Unique | Where-Object { $_ -and (Test-Path $_) }
    $WebRoots = $WebRoots | Select-Object -Unique | Where-Object { $_ -and (Test-Path $_) }
    # Drops roots nested inside another root (avoids scanning and counting the same files twice)
    $WebRootsAll = @($WebRoots | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
    $WebRoots = @($WebRootsAll | Where-Object { $Cur = $_; -not ($WebRootsAll | Where-Object { $_ -ne $Cur -and $Cur.StartsWith($_ + '\', [System.StringComparison]::OrdinalIgnoreCase) }) })

    # 3. STREAMING analysis of IIS / HTTPERR logs
    $CoverageGap = $false
    $CoverageText = ""
    if ($LogPaths.Count -eq 0) {
        $Result.StatusAttempts = "UNKNOWN (No IIS log folder found)"
        $Result.StatusKeyTheft = "UNKNOWN"
    } else {
        $RegexExploit = [regex]::new("(/\.\.\./|\\\.\.\\|\([XS]\([^)]+\)\)|(%E2%80%9[CD]|%EF%BC%82).*%E2%80%A[89]|[^\s]{450,})", [System.Text.RegularExpressions.RegexOptions]::Compiled)
        $RegexKeyTheft = [regex]::new("(ValidationKey|DecryptionKey|MachineKeySection|Application\([`"']?\d+[`"']?\))", [System.Text.RegularExpressions.RegexOptions]::Compiled)
        $RegexCombined = [regex]::new("(/\.\.\./|\\\.\.\\|\([XS]\([^)]+\)\)|(%E2%80%9[CD]|%EF%BC%82).*%E2%80%A[89]|[^\s]{450,}|ValidationKey|DecryptionKey|MachineKeySection|Application\([`"']?\d+[`"']?\))", [System.Text.RegularExpressions.RegexOptions]::Compiled)

        $PrefilterPattern = $RegexCombined.ToString() + '|(?i:web\.config|\([A-Z]\()|\.\.|~\d|bytes=\d+-,\d+-|(?m:^#(?:Fields|Date):)'
        $RegexPrefilter = [regex]::new($PrefilterPattern, [System.Text.RegularExpressions.RegexOptions]::Compiled)

        $LogHits = [System.Collections.Generic.List[PSObject]]::new()
        $AttackerIPs = [System.Collections.Generic.HashSet[string]]::new()
        $CountAttempts = 0
        $CountKeyTheft = 0
        $CountKeyTheft200 = 0
        $CountAttackerPost = 0
        $CountBypass = 0
        $CountBypass200 = 0
        $ShortNameHits = @{}
        $LogDateMin = $null
        $LogDateMax = $null

        $LogFilesToScan = foreach ($Path in $LogPaths) {
            Get-ChildItem -Path $Path -Recurse -Filter "*.log" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $StartDate }
        }

        foreach ($LogFile in $LogFilesToScan) {
            $CurrentFile = $LogFile.FullName
            $Fields = $null
            $idxDate = -1; $idxTime = -1; $idxIp = -1; $idxMethod = -1; $idxUri = -1; $idxQuery = -1; $idxStatus = -1; $idxRange = -1

            try {
                Get-CandidateLine -Path $CurrentFile -Regex $RegexPrefilter | ForEach-Object {
                    $Line = $_
                    foreach ($Once in 1) {
                    if ($Line.Length -eq 0) { continue }
                    if ($Line[0] -eq '#') {
                        if ($Line.StartsWith("#Date:") -and $LogFile.Name -like "u_*") {
                            try {
                                $Dh = [datetime]::ParseExact($Line.Substring(6).Trim(), "yyyy-MM-dd HH:mm:ss", $null)
                                if ($null -eq $LogDateMin -or $Dh -lt $LogDateMin) { $LogDateMin = $Dh }
                                if ($null -eq $LogDateMax -or $Dh -gt $LogDateMax) { $LogDateMax = $Dh }
                            } catch {}
                        }
                        if ($Line.StartsWith("#Fields:")) {
                            $Fields = ($Line.Substring(8)).Trim().Split(' ')
                            $idxDate   = [Array]::IndexOf($Fields, "date")
                            $idxTime   = [Array]::IndexOf($Fields, "time")
                            $idxIp     = [Array]::IndexOf($Fields, "c-ip")
                            $idxMethod = [Array]::IndexOf($Fields, "cs-method")
                            $idxUri    = [Array]::IndexOf($Fields, "cs-uri-stem")
                            $idxQuery  = [Array]::IndexOf($Fields, "cs-uri-query")
                            $idxStatus = [Array]::IndexOf($Fields, "sc-status")
                            for ($ri = 0; $ri -lt $Fields.Count; $ri++) { if ($Fields[$ri] -match "range") { $idxRange = $ri; $RangeLogged = $true } }
                        }
                        continue
                    }

                    # iis2bleed: multi-range with two open-ended ranges (Range field of advanced logging)
                    if ($idxRange -ge 0 -and $Line.IndexOf("bytes=") -ge 0) {
                        $Cr = $Line.Split(' ')
                        if ($Cr.Count -ge $Fields.Count -and $Cr[$idxRange] -match "bytes=\d+-,\d+-(,|$)") {
                            $IpR = if ($idxIp -ge 0) { $Cr[$idxIp] } else { "N/A" }
                            $Tr = $null
                            if ($idxDate -ge 0 -and $idxTime -ge 0) { try { $Tr = [datetime]::ParseExact("$($Cr[$idxDate]) $($Cr[$idxTime])", "yyyy-MM-dd HH:mm:ss", $null).ToLocalTime() } catch {} }
                            $StR = if ($idxStatus -ge 0) { $Cr[$idxStatus] } else { "" }
                            Add-Ioc -Flaw "CVE-2026-145705" -Category "iis2bleed request" -Confidence "High" -Source "IIS logs (Range field)" -Timestamp $Tr -Description "Multi-range request with two open-ended ranges (published iis2bleed technique)" -Details "IP $IpR Range $($Cr[$idxRange])" -DedupKey ""
                            Add-IpHit -Ip $IpR -Flaws @("CVE-2026-145705") -Status $StR -Timestamp $Tr
                        }
                    }

                    # iis2bleed: 404 on an 8.3 short name (remembered to correlate with a 206 from the same IP)
                    if ($Line.IndexOf('~') -ge 0 -and $Fields -and $idxStatus -ge 0 -and $idxIp -ge 0 -and $idxUri -ge 0 -and $idxDate -ge 0 -and $idxTime -ge 0) {
                        $Cx = $Line.Split(' ')
                        if ($Cx.Count -ge $Fields.Count -and $Cx[$idxStatus] -eq "404" -and $Cx[$idxUri] -match "~\d") {
                            $T404 = $null
                            try { $T404 = [datetime]::ParseExact("$($Cx[$idxDate]) $($Cx[$idxTime])", "yyyy-MM-dd HH:mm:ss", $null) } catch {}
                            if ($T404) {
                                $IpS = $Cx[$idxIp]
                                if (-not $ShortNameHits.ContainsKey($IpS)) { $ShortNameHits[$IpS] = [System.Collections.Generic.List[datetime]]::new() }
                                if ($ShortNameHits[$IpS].Count -lt 50) { $ShortNameHits[$IpS].Add($T404) }
                            }
                        }
                    }

                    if ($Line.Length -lt 450 -and $Line.IndexOf('%') -lt 0 -and $Line.IndexOf("..") -lt 0 -and $Line.IndexOf('(') -lt 0 -and $Line.IndexOf("Key") -lt 0 -and $Line.IndexOf("web.config", [System.StringComparison]::OrdinalIgnoreCase) -lt 0 -and $Line.IndexOf("~") -lt 0) {
                        continue
                    }

                    if (-not $RegexCombined.IsMatch($Line) -and $Line -notmatch "web\.config|\([A-Z]\(|\.\.") { continue }

                    $Cols = $Line.Split(' ')
                    $DateReq = "N/A"; $ClientIP = "N/A"; $Method = "N/A"; $Uri = "N/A"; $Query = ""; $Status = "N/A"
                    $ParsedDateLocal = $null

                    if ($Fields -and $Cols.Count -ge $Fields.Count) {
                        if ($idxDate -ge 0 -and $idxTime -ge 0) {
                            $DateReq = "$($Cols[$idxDate]) $($Cols[$idxTime])"
                            try { $ParsedDateLocal = [datetime]::ParseExact($DateReq, "yyyy-MM-dd HH:mm:ss", $null).ToLocalTime() } catch {}
                        }
                        if ($idxIp -ge 0)     { $ClientIP = $Cols[$idxIp] }
                        if ($idxMethod -ge 0) { $Method   = $Cols[$idxMethod] }
                        if ($idxUri -ge 0)    { $Uri      = $Cols[$idxUri] }
                        if ($idxQuery -ge 0)  { $Query    = $Cols[$idxQuery] }
                        if ($idxStatus -ge 0) { $Status   = $Cols[$idxStatus] }
                    } else {
                        if ($Cols.Count -ge 2) {
                            $DateReq = "$($Cols[0]) $($Cols[1])"
                            try { $ParsedDateLocal = [datetime]::ParseExact($DateReq, "yyyy-MM-dd HH:mm:ss", $null).ToLocalTime() } catch {}
                        }
                        if ($Cols.Count -ge 3) { $ClientIP = $Cols[2] }
                        $Uri = $Line.Substring(0, [Math]::Min(250, $Line.Length))
                    }

                    $IsKeyTheft = $RegexKeyTheft.IsMatch($Line)

                    # CVE-2026-105519: cookieless marker + traversal, or web.config served with a 200
                    $Target = "$Uri $Query"
                    $IsBypass = ($Uri -match "\([A-Z]\(" -and $Target -match "[\\/]\.\.|\.\.[\\/]|%2e%2e|%5c%2e%2e") -or
                                ($Uri -match "\.\.$" -and $Query -match "\\\.\.") -or
                                ($Uri -match "/web\.config" -and $Status -eq "200")
                    # The broad filter above must not count harmless lines
                    $MatchesNemes = $RegexCombined.IsMatch($Line)
                    if (-not $IsBypass -and -not $MatchesNemes) { continue }

                    if ($IsExchange -and -not $IsKeyTheft -and -not $IsBypass -and $Uri -match "^/(owa|mapi|ecp|ews|Microsoft-Server-ActiveSync)/" -and $Line -notmatch "(%E2%80%9[CD]|%EF%BC%82|%E2%80%A[89]|/\.\.\./|\\\.\.\\)") {
                        continue
                    }

                    $LineFailles = [System.Collections.Generic.List[string]]::new()
                    if ($IsKeyTheft -or $MatchesNemes) { $LineFailles.Add("CVE-2026-142748") }
                    $AlertType = if ($IsKeyTheft) { "KEY_THEFT" } else { "NEMESIIS_ATTEMPT" }
                    if ($IsKeyTheft) {
                        $CountKeyTheft++
                        if ($Status -eq "200") { $CountKeyTheft200++ }
                        Add-Ioc -Flaw "CVE-2026-142748" -Category "machineKey read" -Confidence $(if ($Status -eq "200") { "High" } else { "Medium" }) -Source "IIS logs" -Timestamp $ParsedDateLocal -Description "Key read request (HTTP $Status)" -Details "$Method $Uri" -DedupKey "$Status"
                    } elseif ($MatchesNemes) {
                        $CountAttempts++
                        Add-Ioc -Flaw "CVE-2026-142748" -Category "NemesIIS request" -Confidence "Medium" -Source "IIS/HTTPERR logs" -Timestamp $ParsedDateLocal -Description "Exploitation request (manipulated path / injected VB code)" -Details "$Method $Uri" -DedupKey ""
                    }

                    if ($IsBypass) {
                        $CountBypass++
                        $LineFailles.Add("CVE-2026-105519")
                        if ($Status -eq "200") { $CountBypass200++ }
                        if (-not $IsKeyTheft) { $AlertType = $(if ($MatchesNemes) { "NEMESIIS_OR_BYPASS_105519" } else { "BYPASS_105519" }) }
                        $IsCfgServed = ($Uri -match "/web\.config" -and $Status -eq "200")
                        Add-Ioc -Flaw "CVE-2026-105519" -Category "IIS bypass request" -Confidence $(if ($IsCfgServed) { "High" } else { "Medium" }) -Source "IIS logs" -Timestamp $ParsedDateLocal -Proof $IsCfgServed -Description $(if ($IsCfgServed) { "web.config served to a client (HTTP 200)" } else { "Cookieless request + traversal" }) -Details "$Method $Uri $Query" -DedupKey "$IsCfgServed"
                    }

                    Add-IpHit -Ip $ClientIP -Flaws $LineFailles -Status $Status -Timestamp $ParsedDateLocal

                    if ($ClientIP -ne "N/A" -and $ClientIP -ne "-" -and $ClientIP -ne "127.0.0.1" -and $ClientIP -ne "::1") {
                        [void]$AttackerIPs.Add($ClientIP)
                    }

                    if ($ParsedDateLocal -and $Status -notmatch "^(400|403|404)$") {
                        $ExploitTimestampsLocal.Add($ParsedDateLocal)
                    }

                    if ($IsKeyTheft -and $Status -eq "200" -and $ParsedDateLocal) {
                        $CompromiseTimeline.Add([PSCustomObject]@{
                            Timestamp = $ParsedDateLocal
                            Source    = "machineKey theft from memory (HTTP 200 - IP: $ClientIP)"
                        })
                    }

                    if ($LogHits.Count -lt $MaxDetails) {
                        $FullTarget = "$Uri $Query".Trim()
                        if ($FullTarget.Length -gt 300) { $FullTarget = $FullTarget.Substring(0, 300) + "..." }
                        $LogHits.Add([PSCustomObject]@{
                            Server     = $env:COMPUTERNAME
                            Role        = $RoleLabel
                            AlertType = $AlertType
                            DateUTC     = $DateReq
                            LocalTime = if ($ParsedDateLocal) { $ParsedDateLocal.ToString("yyyy-MM-dd HH:mm:ss") } else { "N/A" }
                            SourceIP   = $ClientIP
                            Method      = $Method
                            HttpCode   = $Status
                            TargetUrl   = $FullTarget
                            LogFile  = $CurrentFile
                        })
                    }
                    }
                }
            } catch {}
        }

        if ($AttackerIPs.Count -gt 0) {
            $RegexPost = [regex]::new('(?m:^#Fields:)| POST ', [System.Text.RegularExpressions.RegexOptions]::Compiled)
            foreach ($LogFile in $LogFilesToScan) {
                $CurrentFile = $LogFile.FullName
                $iIpP = -1
                Get-CandidateLine -Path $CurrentFile -Regex $RegexPost | ForEach-Object {
                    $Line = $_
                    if ($Line.StartsWith("#Fields:")) {
                        $iIpP = [Array]::IndexOf(($Line.Substring(8)).Trim().Split(' '), "c-ip")
                        return
                    }
                    $Cols = $Line.Split(' ')
                    $PostIp = $null
                    if ($iIpP -ge 0 -and $Cols.Count -gt $iIpP) {
                        if ($AttackerIPs.Contains($Cols[$iIpP])) { $PostIp = $Cols[$iIpP] }
                    } else {
                        foreach ($IPc in $AttackerIPs) { if ($Line.IndexOf($IPc) -ge 0) { $PostIp = $IPc; break } }
                    }
                    if ($PostIp) {
                        $CountAttackerPost++
                        if ($LogHits.Count -lt $MaxDetails) {
                            $PostLocal = $null
                            if ($Cols.Count -ge 2) {
                                try { $PostLocal = [datetime]::ParseExact("$($Cols[0]) $($Cols[1])", "yyyy-MM-dd HH:mm:ss", $null).ToLocalTime() } catch {}
                            }
                            $LogHits.Add([PSCustomObject]@{
                                Server     = $env:COMPUTERNAME
                                Role        = $RoleLabel
                                AlertType = "POST_FROM_ATTACKER_IP"
                                DateUTC     = if ($Cols.Count -ge 2) { "$($Cols[0]) $($Cols[1])" } else { "N/A" }
                                LocalTime = if ($PostLocal) { $PostLocal.ToString("yyyy-MM-dd HH:mm:ss") } else { "N/A" }
                                SourceIP   = $PostIp
                                Method      = "POST"
                                HttpCode   = "TO_CHECK"
                                TargetUrl   = $Line.Substring(0, [Math]::Min(250, $Line.Length))
                                LogFile  = $CurrentFile
                            })
                        }
                    }
                }
            }
        }

        # iis2bleed: correlation of a 404 on an 8.3 short name followed by a 206 from the same IP (< 10 min)
        if ($ShortNameHits.Count -gt 0) {
            $RegexPartial = [regex]::new('(?m:^#Fields:)| 206 ', [System.Text.RegularExpressions.RegexOptions]::Compiled)
            foreach ($LogFile in $LogFilesToScan) {
                $Fx = $null
                $iIp = -1; $iSt = -1; $iDt = -1; $iTm = -1
                Get-CandidateLine -Path $LogFile.FullName -Regex $RegexPartial | ForEach-Object {
                    $Line = $_
                    if ($Line.StartsWith("#Fields:")) {
                        $Fx = ($Line.Substring(8)).Trim().Split(' ')
                        $iIp = [Array]::IndexOf($Fx, "c-ip"); $iSt = [Array]::IndexOf($Fx, "sc-status")
                        $iDt = [Array]::IndexOf($Fx, "date"); $iTm = [Array]::IndexOf($Fx, "time")
                        return
                    }
                    if ($null -eq $Fx -or $iIp -lt 0 -or $iSt -lt 0 -or $iDt -lt 0 -or $iTm -lt 0) { return }
                    $Cy = $Line.Split(' ')
                    if ($Cy.Count -lt $Fx.Count -or $Cy[$iSt] -ne "206") { return }
                    $Ip = $Cy[$iIp]
                    if (-not $ShortNameHits.ContainsKey($Ip)) { return }
                    $T206 = $null
                    try { $T206 = [datetime]::ParseExact("$($Cy[$iDt]) $($Cy[$iTm])", "yyyy-MM-dd HH:mm:ss", $null) } catch {}
                    if (-not $T206) { return }
                    foreach ($T404 in $ShortNameHits[$Ip]) {
                        $Delta = ($T206 - $T404).TotalSeconds
                        if ($Delta -ge 0 -and $Delta -le 600) {
                            Add-Ioc -Flaw "CVE-2026-145705" -Category "iis2bleed request" -Confidence "Medium" -Source "IIS logs" -Timestamp $T206.ToLocalTime() -Description "404 on an 8.3 short name followed by a 206 to the same IP (< 10 min)" -Details "IP $Ip (see 12b)" -DedupKey ""
                            Add-IpHit -Ip $Ip -Flaws @("CVE-2026-145705") -Status "206" -Timestamp $T206.ToLocalTime()
                            break
                        }
                    }
                }
            }
        }

        $IpRows = @($IpStats.Values | Sort-Object @{E = { $_.Http200 }; Descending = $true}, @{E = { $_.Requests }; Descending = $true})
        $IpTotalReq = [int](($IpRows | Measure-Object -Property Requests -Sum).Sum)
        $IpTotal200 = [int](($IpRows | Measure-Object -Property Http200 -Sum).Sum)
        $Result.IpDetails = @($IpRows | Select-Object -First $MaxDetails | ForEach-Object {
            [PSCustomObject]@{
                Server         = $env:COMPUTERNAME
                IP              = $_.IP
                Flaws         = (@($_.Flaws) | Sort-Object) -join " + "
                Requests        = $_.Requests
                Http200         = $_.Http200
                HttpCodes       = (($_.Codes.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "$($_.Name)x$($_.Value)" }) -join ", ")
                FirstRequest = if ($_.First) { $_.First.ToString("yyyy-MM-dd HH:mm:ss") } else { "N/A" }
                LastRequest = if ($_.Last) { $_.Last.ToString("yyyy-MM-dd HH:mm:ss") } else { "N/A" }
            }
        })
        if ($IpRows.Count -gt 0) {
            $Result.StatusSourceIps = "DETECTED ($($IpRows.Count) source IP(s), $IpTotalReq exploitation request(s), $IpTotal200 of them with HTTP 200)"
        } else {
            $Result.StatusSourceIps = "OK (no exploitation request)"
        }
        $Result.LogsDetails = $LogHits
        $Result.LogAttempts = $CountAttempts
        $Result.KeyTheftRequests = $CountKeyTheft
        $Result.AttackerPostRequests = $CountAttackerPost
        $Result.BypassRequests = $CountBypass

        if ($CountBypass -gt 0) {
            $Result.StatusIisBypass = "DETECTED ($CountBypass suspicious request(s), $CountBypass200 of them with HTTP 200)"
        } else {
            $Result.StatusIisBypass = "OK (No trace - inconclusive)"
        }

        if ($CountAttempts -gt 0) {
            $Result.StatusAttempts = "DETECTED ($CountAttempts NemesIIS request(s))"
        } else {
            $Result.StatusAttempts = "OK"
        }

        if ($CountKeyTheft -gt 0) {
            if ($CountKeyTheft200 -gt 0) {
                $Result.StatusKeyTheft = "COMPROMISED ($CountKeyTheft200 ValidationKey/DecryptionKey read(s) with HTTP 200!)"
            } else {
                $Result.StatusKeyTheft = "DETECTED ($CountKeyTheft key read attempt(s))"
            }
        } else {
            $Result.StatusKeyTheft = "OK"
        }

        # Coverage: an "OK" only has value if the logs cover the analyzed period
        $LogFileCount = @($LogFilesToScan | Where-Object { $_.Name -like "u_*" }).Count
        if ($LogFileCount -eq 0) {
            $CoverageGap = $true
            $CoverageText = "no IIS log file modified since $($StartDate.ToString('yyyy-MM-dd'))"
        } elseif ($LogDateMin -and $LogDateMin.Date -gt $StartDate.Date.AddDays(1)) {
            $CoverageGap = $true
            $CoverageText = "IIS logs only available from $($LogDateMin.ToString('yyyy-MM-dd')) to $($LogDateMax.ToString('yyyy-MM-dd')) ($LogFileCount file(s)), nothing between $($StartDate.ToString('yyyy-MM-dd')) and $($LogDateMin.ToString('yyyy-MM-dd'))"
        }
        if ($CoverageGap) {
            $Result.LogWarning = "WARNING: $CoverageText. Checks 2, 2b and 3 do not cover the whole period: the absence of traces is not conclusive."
        }
    }

    # 3b. Log retention and field diagnostics (IIS, HTTPERR, Exchange HttpProxy)
    $DiagRows = [System.Collections.Generic.List[PSObject]]::new()
    $DiagDirs = [System.Collections.Generic.List[string]]::new()
    foreach ($Lp in $LogPaths) { $DiagDirs.Add($Lp) }
    if ($IsExchange -and $env:ExchangeInstallPath) {
        $HpRoot = Join-Path $env:ExchangeInstallPath "Logging\HttpProxy"
        if (Test-Path $HpRoot) { Get-ChildItem -Path $HpRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { $DiagDirs.Add($_.FullName) } }
    }
    foreach ($Dir in ($DiagDirs | Select-Object -Unique)) {
        $DiagType = if ($Dir -match 'HTTPERR') { "HTTPERR" } elseif ($Dir -match 'HttpProxy') { "HttpProxy Exchange" } else { "IIS" }
        $Lf = @(Get-ChildItem -Path $Dir -Recurse -File -Force -Filter "*.log" -ErrorAction SilentlyContinue)
        if ($Lf.Count -eq 0) {
            $DiagRows.Add([PSCustomObject]@{ Server = $env:COMPUTERNAME; Type = $DiagType; Folder = $Dir; Files = 0; Oldest = "N/A"; Newest = "N/A"; SizeMB = 0; IisFields = "-"; Observation = "no .log file" })
            continue
        }
        $Dated = foreach ($F in $Lf) {
            $D = $F.LastWriteTime
            if ($F.Name -match '(\d{4})(\d{2})(\d{2})\d{2}-\d+\.log$') { try { $D = [datetime]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) } catch {} }
            elseif ($F.Name -match '(?<![0-9])(\d{2})(\d{2})(\d{2})\.log$') { try { $D = [datetime]::new(2000 + [int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) } catch {} }
            [PSCustomObject]@{ File = $F; Date = $D }
        }
        $Sorted = @($Dated | Sort-Object Date)
        $Old = $Sorted[0].Date
        $New = $Sorted[-1].Date
        $FieldsText = "-"
        $IisNewest = @($Sorted | Where-Object { $_.File.Name -like "u_ex*" } | Select-Object -Last 1)
        if ($IisNewest.Count -gt 0) {
            try {
                $FieldLine = Get-Content -LiteralPath $IisNewest[0].File.FullName -TotalCount 12 -ErrorAction Stop | Where-Object { $_ -like "#Fields:*" } | Select-Object -First 1
                if ($FieldLine) {
                    $FieldsText = "query:{0} ip:{1} status:{2} range:{3} ua:{4}" -f $(if ($FieldLine -match 'cs-uri-query') { "OK" } else { "ABSENT" }), $(if ($FieldLine -match 'c-ip') { "OK" } else { "ABSENT" }), $(if ($FieldLine -match 'sc-status') { "OK" } else { "ABSENT" }), $(if ($FieldLine -match 'cs\(Range\)') { "OK" } else { "ABSENT" }), $(if ($FieldLine -match 'User-Agent') { "OK" } else { "ABSENT" })
                }
            } catch {}
        }
        $Obs = ""
        if ($Old.Date -gt $StartDate.Date.AddDays(1)) { $Obs = "insufficient retention: nothing before $($Old.ToString('yyyy-MM-dd')) (analysis period starts $($StartDate.ToString('yyyy-MM-dd')))" }
        if ($FieldsText -like "*query:ABSENT*") { $Obs = ($Obs + " ; query string not logged").TrimStart(' ', ';') }
        $DiagRows.Add([PSCustomObject]@{
            Server     = $env:COMPUTERNAME
            Type        = $DiagType
            Folder     = $Dir
            Files    = $Lf.Count
            Oldest  = $Old.ToString("yyyy-MM-dd")
            Newest  = $New.ToString("yyyy-MM-dd")
            SizeMB    = [math]::Round((($Lf | Measure-Object Length -Sum).Sum) / 1MB, 1)
            IisFields   = $FieldsText
            Observation = $Obs
        })
    }
    $Result.DiagLogs = $DiagRows
    # The status only depends on IIS request logs; HTTPERR and HttpProxy remain informational
    $DiagIisRows = @($DiagRows | Where-Object { $_.Type -eq "IIS" -and $_.Files -gt 0 })
    $DiagBad = @($DiagIisRows | Where-Object { $_.Observation })
    if ($DiagIisRows.Count -eq 0) {
        $Result.StatusLogRetention = "DETECTED (no IIS log found)"
    } elseif ($DiagBad.Count -gt 0) {
        $OldIis = ($DiagIisRows | Sort-Object Oldest | Select-Object -First 1).Oldest
        $Result.StatusLogRetention = "DETECTED (IIS logs only available since $OldIis)"
    } else {
        $Result.StatusLogRetention = "OK (IIS log retention is sufficient)"
    }

    # 4. ASP.NET compilation artifacts (.vb / .dll)
    $TempPaths = @(
        "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files",
        "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files",
        "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
        "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files"
    ) | Where-Object { Test-Path $_ }

    $VbTimestampsLocal = [System.Collections.Generic.List[datetime]]::new()

    if ($TempPaths.Count -eq 0) {
        $Result.StatusCompilation = "OK (No Temporary ASP.NET Files folder)"
    } else {
        $CompilationHits = @("*.vb", "*.dll") | ForEach-Object { Get-ChildItem -Path $TempPaths -Recurse -File -Filter $_ -ErrorAction SilentlyContinue } |
            Where-Object { $_.CreationTime -ge $ArtifactStartDate -or $_.LastWriteTime -ge $ArtifactStartDate } |
            Select-Object @{N="Server";E={$env:COMPUTERNAME}}, CreationTime, LastWriteTime, Length, FullName

        $VbFiles = $CompilationHits | Where-Object { $_.FullName -like "*.vb" }
        $Result.CompiledVbFiles = ($VbFiles | Measure-Object).Count
        $TotalCompilation = ($CompilationHits | Measure-Object).Count
        $Result.CompilationDetails = $CompilationHits | Select-Object -First $MaxDetails

        if ($Result.CompiledVbFiles -gt 0) {
            $Result.StatusCompilation = "COMPROMISED ($($Result.CompiledVbFiles) compiled .vb file(s))"
            foreach ($Vb in $VbFiles) {
                $EarliestVb = if ($Vb.CreationTime -lt $Vb.LastWriteTime) { $Vb.CreationTime } else { $Vb.LastWriteTime }
                $VbTimestampsLocal.Add($EarliestVb)
                $CompromiseTimeline.Add([PSCustomObject]@{
                    Timestamp = $EarliestVb
                    Source    = "Dynamic .vb compilation ($($Vb.FullName | Split-Path -Leaf))"
                })
            }
        } elseif ($TotalCompilation -gt 0) {
            $Result.StatusCompilation = "DETECTED ($TotalCompilation recent DLL(s) to check)"
        } else {
            $Result.StatusCompilation = "OK"
        }
    }

    # 5. Recent webshells in web directories
    if ($WebRoots.Count -eq 0) {
        $Result.StatusWebshells = "UNKNOWN (No web directory found)"
    } else {
        $WebShellHits = [System.Collections.Generic.List[PSObject]]::new()
        $CountWebshells = 0
        $WebExt  = @('.aspx', '.ashx', '.asmx', '.vb', '.cs')
        $SensExtFort = @('.asp', '.php', '.jsp', '.exe', '.dll', '.ps1', '.bat', '.cmd', '.vbs', '.pfx', '.p12', '.pem', '.cer', '.zip', '.7z', '.rar', '.dmp')
        $SensExtFaible = @('.config', '.asax', '.ascx', '.master', '.cshtml')
        $RecentHits = [System.Collections.Generic.List[PSObject]]::new()
        $CountRecent = 0
        # Single traversal per root (hidden files included): webshells, webshell audit log, recent sensitive files
        foreach ($Root in $WebRoots) {
            Get-ChildItem -Path $Root -Recurse -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.CreationTime -ge $ArtifactStartDate -or $_.LastWriteTime -ge $ArtifactStartDate } |
                ForEach-Object {
                    $Ext = $_.Extension.ToLowerInvariant()
                    if ($WebExt -contains $Ext) {
                        $CountWebshells++
                        $Wc = Test-WebShellContent $_
                        if ($WebShellAll.Count -lt 2000) {
                            $WebShellAll.Add([PSCustomObject]@{ Path = $_.FullName; Confidence = $Wc.Confidence; Reason = $Wc.Reason })
                        }
                        if ($WebShellHits.Count -lt $MaxDetails) {
                            $WebShellHits.Add([PSCustomObject]@{
                                Server      = $env:COMPUTERNAME
                                Role         = $RoleLabel
                                Created     = $_.CreationTime
                                Modified = $_.LastWriteTime
                                Size       = $_.Length
                                Confidence    = $Wc.Confidence
                                Reason        = $Wc.Reason
                                SHA256       = $Wc.SHA256
                                Path       = $_.FullName
                            })
                            Add-Ioc -Flaw "CVE-2026-142748 + CVE-2026-105519" -Category "Webshell / recent web file" -Confidence $Wc.Confidence -Source "Web directories" -Timestamp $_.CreationTime -Description $Wc.Reason -Details $_.FullName -DedupKey $_.FullName
                        }
                        $EarliestWs = if ($_.CreationTime -lt $_.LastWriteTime) { $_.CreationTime } else { $_.LastWriteTime }
                        $CompromiseTimeline.Add([PSCustomObject]@{
                            Timestamp = $EarliestWs
                            Source    = "Webshell drop/modification ($($_.Name))"
                        })
                    }
                    elseif ($_.Name -eq '.filemanager-audit.log') {
                        # Log written by the webshell file manager: proves it was active
                        $CountWebshells++
                        if ($WebShellAll.Count -lt 2000) {
                            $WebShellAll.Add([PSCustomObject]@{ Path = $_.FullName; Confidence = "High"; Reason = "Webshell audit log" })
                        }
                        if ($WebShellHits.Count -lt $MaxDetails) {
                            $WebShellHits.Add([PSCustomObject]@{
                                Server      = $env:COMPUTERNAME
                                Role         = $RoleLabel
                                Created     = $_.CreationTime
                                Modified = $_.LastWriteTime
                                Size       = $_.Length
                                Confidence    = "High"
                                Reason        = "Webshell audit log (.filemanager-audit.log: IPs, actions, paths)"
                                SHA256       = ""
                                Path       = $_.FullName
                            })
                        }
                        Add-Ioc -Flaw "CVE-2026-142748 + CVE-2026-105519" -Category "Webshell / recent web file" -Confidence "High" -Source "Web directories" -Timestamp $_.CreationTime -Description "Webshell audit log (.filemanager-audit.log): keep it, it contains the attacker's IPs and actions" -Details $_.FullName -Proof $true -DedupKey $_.FullName
                    }
                    elseif (($SensExtFort -contains $Ext) -or ($SensExtFaible -contains $Ext)) {
                        $CountRecent++
                        $Conf = if ($SensExtFort -contains $Ext) { "Medium" } else { "Low" }
                        if ($RecentHits.Count -lt $MaxDetails) {
                            $RecentHits.Add([PSCustomObject]@{
                                Server      = $env:COMPUTERNAME
                                Role         = $RoleLabel
                                Created     = $_.CreationTime
                                Modified = $_.LastWriteTime
                                Size       = $_.Length
                                Confidence    = $Conf
                                Extension    = $Ext
                                Path       = $_.FullName
                            })
                            Add-Ioc -Flaw "CVE-2026-142748 + CVE-2026-105519" -Category "Recent sensitive file" -Confidence $Conf -Source "Web directories" -Timestamp $_.CreationTime -Description "$Ext file created or modified since $($ArtifactStartDate.ToString('yyyy-MM-dd')) in a web directory" -Details $_.FullName -DedupKey $Ext
                        }
                    }
                }
        }
        $Result.RecentFilesDetails = $RecentHits
        $Result.StatusRecentFiles = if ($CountRecent -gt 0) { "DETECTED ($CountRecent sensitive file(s) created/modified since $($ArtifactStartDate.ToString('yyyy-MM-dd')): scripts, binaries, archives, certificates, config)" } else { "OK" }
        $Result.WebshellsDetails = $WebShellHits
        $Result.PotentialWebshells = $CountWebshells

        if ($CountWebshells -gt 0) {
            $Result.StatusWebshells = "COMPROMISED ($CountWebshells modified web file(s))"
        } else {
            $Result.StatusWebshells = "OK"
        }
    }

    # 6. Child processes of w3wp.exe (Security 4688) with TIME CORRELATION TO AVOID FALSE POSITIVES
    $Any4688 = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4688} -MaxEvents 1 -ErrorAction SilentlyContinue
    if (-not $Any4688) {
        $Result.StatusProcesses = "UNKNOWN (Event 4688 auditing disabled)"
    } else {
        $ShellProcs = "cmd\.exe|powershell\.exe|pwsh\.exe|msbuild\.exe|certutil\.exe|whoami\.exe|rundll32\.exe|regsvr32\.exe|bitsadmin\.exe|net\.exe|nltest\.exe|hostname\.exe|ipconfig\.exe|tasklist\.exe|netstat\.exe|route\.exe"
        $CompilerProcs = "vbc\.exe|csc\.exe"
        $ProcHits = [System.Collections.Generic.List[PSObject]]::new()
        $ConfirmedMaliciousProcs = 0
        $BenignCompilerProcs = 0

        Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4688; StartTime=$ArtifactStartDate} -ErrorAction SilentlyContinue | ForEach-Object {
            $Msg = $_.ToXml()
            if ($Msg -match "(?i)\bartex\b|PrintSpoofer|GodPotato") {
                $EvT = $_.TimeCreated
                $Xi = [xml]$_.ToXml()
                $CmdI = ($Xi.Event.EventData.Data | Where-Object { $_.Name -eq 'CommandLine' }).'#text'
                $NpI  = ($Xi.Event.EventData.Data | Where-Object { $_.Name -eq 'NewProcessName' }).'#text'
                if ("$CmdI $NpI" -match "(?i)\bartex\b|PrintSpoofer|GodPotato") {
                    $Tool = $Matches[0]
                    Add-Ioc -Flaw "CVE-2026-142748 + CVE-2026-105519" -Category "Post-exploitation execution" -Confidence "High" -Source "Security 4688" -Timestamp $EvT -Proof $true -Description "Execution of a tool or attack signature ($Tool)" -Details "$NpI $CmdI" -DedupKey $Tool
                }
            }
            if ($Msg -notmatch "w3wp\.exe") { return }

            $Xml = [xml]$_.ToXml()
            $Creator = ($Xml.Event.EventData.Data | Where-Object { $_.Name -eq 'ParentProcessName' }).'#text'
            $NewProc = ($Xml.Event.EventData.Data | Where-Object { $_.Name -eq 'NewProcessName' }).'#text'
            $CmdLine = ($Xml.Event.EventData.Data | Where-Object { $_.Name -eq 'CommandLine' }).'#text'

            if ($Creator -like "*w3wp.exe" -and ($NewProc -match $ShellProcs -or $NewProc -match $CompilerProcs)) {
                $EvtTime = $_.TimeCreated
                $ProcName = ($NewProc | Split-Path -Leaf)
                $Evaluation = ""
                $IsMalicious = $false

                if ($NewProc -match $ShellProcs) {
                    $IsMalicious = $true
                    $Evaluation = "MALICIOUS (Shell/system tool launched by IIS)"
                } else {
                    $CorrelatedLog = $ExploitTimestampsLocal | Where-Object { [Math]::Abs(($EvtTime - $_).TotalSeconds) -le 120 } | Select-Object -First 1
                    $CorrelatedVb  = $VbTimestampsLocal | Where-Object { [Math]::Abs(($EvtTime - $_).TotalSeconds) -le 120 } | Select-Object -First 1
                    $NearBoot      = ([Math]::Abs(($EvtTime - $LastBoot).TotalMinutes) -le 10)

                    if ($CorrelatedLog) {
                        $IsMalicious = $true
                        $Evaluation = "MALICIOUS (Correlated with an IIS attack request at $($CorrelatedLog.ToString('HH:mm:ss')))"
                    } elseif ($CorrelatedVb) {
                        $IsMalicious = $true
                        $Evaluation = "MALICIOUS (Correlated with dynamic .vb compilation)"
                    } elseif ($NearBoot) {
                        $Evaluation = "LEGITIMATE (csc/vbc compilation at server startup)"
                    } else {
                        $Evaluation = "LEGITIMATE (Standard ASP.NET compilation with no correlated attack request)"
                    }
                }

                if ($IsMalicious) {
                    $ConfirmedMaliciousProcs++
                    $CompromiseTimeline.Add([PSCustomObject]@{
                        Timestamp = $EvtTime
                        Source    = "Malicious execution by w3wp.exe ($ProcName)"
                    })
                } else {
                    $BenignCompilerProcs++
                }

                if ($ProcHits.Count -lt $MaxDetails) {
                    $ProcHits.Add([PSCustomObject]@{
                        Server    = $env:COMPUTERNAME
                        Date       = $EvtTime
                        Evaluation = $Evaluation
                        Parent     = $Creator
                        Processus  = $NewProc
                        Commande   = $CmdLine
                    })
                }
            }
        }
        $Result.ProcessDetails = $ProcHits
        $Result.SuspiciousChildProcesses = $ConfirmedMaliciousProcs
        $Result.BenignCompilerProcesses = $BenignCompilerProcs

        if ($ConfirmedMaliciousProcs -gt 0) {
            $Result.StatusProcesses = "COMPROMISED ($ConfirmedMaliciousProcs correlated malicious execution(s))"
        } elseif ($BenignCompilerProcs -gt 0) {
            $Result.StatusProcesses = "OK ($BenignCompilerProcs legitimate csc/vbc compilation(s) with no correlated attack)"
        } else {
            $Result.StatusProcesses = "OK"
        }
    }

    # 7. Persistence (DeviceHealth task) & local accounts / services triage
    $PersistHits = [System.Collections.Generic.List[PSObject]]::new()

    $MaliciousTask = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -eq "\Microsoft\Windows\DeviceHealth" -or $_.TaskName -eq "DeviceHealth" }
    if ($MaliciousTask) {
        $Result.MaliciousTask = $true
        $Result.StatusPersistence = "COMPROMISED (DeviceHealth task detected)"
        $PersistHits.Add([PSCustomObject]@{ Server=$env:COMPUTERNAME; Type="ScheduledTask"; Name="DeviceHealth"; Details="\Microsoft\Windows\DeviceHealth" })

        $TaskXmlPath = Join-Path $env:WINDIR "System32\Tasks\Microsoft\Windows\DeviceHealth\DeviceHealth"
        if (Test-Path $TaskXmlPath) {
            $TaskFile = Get-Item $TaskXmlPath -ErrorAction SilentlyContinue
            if ($TaskFile) {
                $CompromiseTimeline.Add([PSCustomObject]@{
                    Timestamp = $TaskFile.CreationTime
                    Source    = "DeviceHealth scheduled task created"
                })
            }
        }
    } else {
        $Result.StatusPersistence = "OK"
    }

    Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4720,4732; StartTime=$ArtifactStartDate} -ErrorAction SilentlyContinue | ForEach-Object {
        $Result.ModifiedLocalAccounts++
        if ($PersistHits.Count -lt $MaxDetails) {
            $PersistHits.Add([PSCustomObject]@{
                Server = $env:COMPUTERNAME
                Type    = "LocalAccountOrGroup (ID $($_.Id))"
                Name     = $_.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                Details = ($_.Message -split "`n")[0]
            })
        }
    }

    Get-WinEvent -FilterHashtable @{LogName='System'; ID=7045; StartTime=$ArtifactStartDate} -ErrorAction SilentlyContinue | ForEach-Object {
        $Result.SuspiciousServices++
        if ($PersistHits.Count -lt $MaxDetails) {
            $PersistHits.Add([PSCustomObject]@{
                Server = $env:COMPUTERNAME
                Type    = "NewService (ID 7045)"
                Name     = $_.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                Details = ($_.Message -split "`n")[0..2] -join " | "
            })
        }
    }

    $Result.PersistenceDetails = $PersistHits
    if ($Result.ModifiedLocalAccounts -gt 0 -or $Result.SuspiciousServices -gt 0) {
        $Result.StatusAccountsServices = "DETECTED ($($Result.ModifiedLocalAccounts) account(s)/group(s), $($Result.SuspiciousServices) service(s) since $($ArtifactStartDate.ToString('MM-dd')))"
    } else {
        $Result.StatusAccountsServices = "OK"
    }

    # 8. machineKey audit and optional remediation
    $ConfigFiles = [System.Collections.Generic.List[string]]::new()
    Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\Config\machine.config" -ErrorAction SilentlyContinue | ForEach-Object {
        $ConfigFiles.Add($_.FullName)
    }
    foreach ($Root in $WebRoots) {
        Get-ChildItem -Path $Root -Filter "web.config" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
            $ConfigFiles.Add($_.FullName)
        }
    }

    $KeyHits = [System.Collections.Generic.List[PSObject]]::new()
    $IsPatched = ($Result.PatchesInstalled -and $Result.RebootedAfterPatch)
    $KeysRotatedCount = 0
    $Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

    foreach ($File in ($ConfigFiles | Select-Object -Unique)) {
        [xml]$XmlCfg = Get-Content $File -Encoding UTF8 -ErrorAction SilentlyContinue
        if (-not $XmlCfg) { continue }
        $MKey = $XmlCfg.configuration.'system.web'.machineKey
        if ($MKey) {
            $ValKey = [string]$MKey.validationKey
            $DecKey = [string]$MKey.decryptionKey
            $IsAuto = ($ValKey -match "AutoGenerate" -and $DecKey -match "AutoGenerate")
            $KeyKind = if ($IsAuto) { "AutoGenerate" } else { "HARDCODED STATIC" }

            if ($DoRemediateKeys -and $IsPatched -and -not $IsExchange -and (-not $IsAuto -or $Result.KeyTheftRequests -gt 0) -and $File -like "*web.config") {
                Backup-ConfigFile -Path $File -Stamp $Timestamp
                $Pair = if ($UseSharedFarm -and $SharedKeys) { $SharedKeys } else { New-KeyPair }
                $MKey.SetAttribute("validationKey", $Pair.ValidationKey)
                $MKey.SetAttribute("decryptionKey", $Pair.DecryptionKey)
                $MKey.SetAttribute("validation", "HMACSHA256")
                $MKey.SetAttribute("decryption", "AES")
                $XmlCfg.Save($File)
                $KeysRotatedCount++
                $KeyKind = "REGENERATED (AES / HMACSHA256)"
            }

            $KeyHits.Add([PSCustomObject]@{
                Server       = $env:COMPUTERNAME
                Role          = $RoleLabel
                Status        = $KeyKind
                File       = $File
                Validation    = $MKey.validation
                Decryption    = $MKey.decryption
                ValidationKey = if ($ValKey.Length -gt 16) { $ValKey.Substring(0,16) + "..." } else { $ValKey }
                DecryptionKey = if ($DecKey.Length -gt 16) { $DecKey.Substring(0,16) + "..." } else { $DecKey }
            })
        }
    }

    if ($DoRemediateKeys -and $IsPatched -and -not $IsExchange -and $Result.KeyTheftRequests -gt 0 -and $KeysRotatedCount -eq 0) {
        foreach ($Root in $WebRoots) {
            $RootCfg = Join-Path $Root "web.config"
            if (Test-Path $RootCfg) {
                [xml]$XmlCfg = Get-Content $RootCfg -Encoding UTF8 -ErrorAction SilentlyContinue
                if (-not $XmlCfg.configuration) { continue }
                Backup-ConfigFile -Path $RootCfg -Stamp $Timestamp
                if (-not $XmlCfg.configuration.'system.web') {
                    $SysWeb = $XmlCfg.CreateElement("system.web")
                    $XmlCfg.configuration.AppendChild($SysWeb) | Out-Null
                }
                $NewMKey = $XmlCfg.CreateElement("machineKey")
                $Pair = if ($UseSharedFarm -and $SharedKeys) { $SharedKeys } else { New-KeyPair }
                $NewMKey.SetAttribute("validationKey", $Pair.ValidationKey)
                $NewMKey.SetAttribute("decryptionKey", $Pair.DecryptionKey)
                $NewMKey.SetAttribute("validation", "HMACSHA256")
                $NewMKey.SetAttribute("decryption", "AES")
                $XmlCfg.configuration.'system.web'.AppendChild($NewMKey) | Out-Null
                $XmlCfg.Save($RootCfg)
                $KeysRotatedCount++
            }
        }
    }

    $Result.MachineKeysDetails = $KeyHits
    $Result.StaticKeysFound = ($KeyHits | Where-Object { $_.Status -eq "HARDCODED STATIC" }).Count

    if ($IsExchange -and $Result.StatusKeyTheft -like "COMPROMISED*") {
        $Result.StatusMachineKey = "COMPROMISED (Keys read with HTTP 200: rotation is not supported by Microsoft on Exchange, server reinstallation required)"
    } elseif ($IsExchange -and $Result.KeyTheftRequests -gt 0) {
        $Result.StatusMachineKey = "DETECTED (Key read attempts without HTTP 200: monitor, no rotation on Exchange)"
    } elseif ($IsExchange) {
        $Result.StatusMachineKey = "OK (Managed natively by Exchange)"
    } elseif ($Result.StaticKeysFound -gt 0) {
        $Result.StatusMachineKey = "DETECTED ($($Result.StaticKeysFound) hardcoded static key(s))"
    } elseif ($KeysRotatedCount -gt 0) {
        $Result.StatusMachineKey = "OK ($KeysRotatedCount web.config file(s) regenerated)"
    } else {
        $Result.StatusMachineKey = "OK (AutoGenerate)"
    }

    # 9. Detection of ViewState validation errors (Event ID 1309 / code 4009)
    $AppLogExists = Get-WinEvent -ListLog Application -ErrorAction SilentlyContinue
    if (-not $AppLogExists) {
        $Result.StatusViewState = "UNKNOWN (Application log not accessible)"
    } else {
        $ViewStateHits = [System.Collections.Generic.List[PSObject]]::new()
        $CountViewState = 0
        Get-WinEvent -FilterHashtable @{LogName='Application'; ID=1309; StartTime=$StartDate} -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Message -match "4009|Viewstate verification failed|Validation of viewstate MAC failed") {
                $CountViewState++
                if ($ViewStateHits.Count -lt $MaxDetails) {
                    $ViewStateHits.Add([PSCustomObject]@{
                        Server = $env:COMPUTERNAME
                        Date    = $_.TimeCreated
                        Message = ($_.Message -split "`n")[0..3] -join " | "
                    })
                }
            }
        }
        $Result.ViewStateDetails = $ViewStateHits
        $Result.ViewStateErrors = $CountViewState

        if ($CountViewState -gt 0) {
            $Result.StatusViewState = "DETECTED ($CountViewState ViewState MAC error(s))"
        } else {
            $Result.StatusViewState = "OK"
        }
    }

    # 9b. Additional IOCs per flaw (Defender, crashes, bugchecks, transport agents, exclusions)
    $Limitations = [System.Collections.Generic.List[string]]::new()
    if (-not $Any4688) { $Limitations.Add("4688 auditing inactive") }
    if ($CoverageGap) { $Limitations.Add("incomplete log coverage: $CoverageText") }
    if ($LogPaths.Count -gt 0 -and -not $RangeLogged) { $Limitations.Add("Range header not logged (partial iis2bleed detection)") }

    if (Get-WinEvent -ListLog "Microsoft-Windows-Windows Defender/Operational" -ErrorAction SilentlyContinue) {
        Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; ID=1116,1117; StartTime=$ArtifactStartDate} -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Message -match 'Name:\s*(\S*(IISNemes|IISMemLeak|IISLeak|IISAuthBypass|SuspSharePointInstance|SharePointLoadShell)\S*)') {
                $Tn = $Matches[1]
                $Fa = if ($Tn -match 'IISMemLeak|IISLeak|IISAuthBypass') { "CVE-2026-105519" } else { "CVE-2026-142748" }
                Add-Ioc -Flaw $Fa -Category "Defender detection" -Confidence "Medium" -Source "Microsoft Defender (event $($_.Id))" -Timestamp $_.TimeCreated -Description "Detection $Tn" -DedupKey $Tn
            }
        }
    } else {
        $Limitations.Add("Defender log missing")
    }

    $Crash = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ID=1000; StartTime=$ArtifactStartDate} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'w3wp\.exe' })
    if ($Crash.Count -gt 0) {
        $FirstCrash = ($Crash | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated
        Add-Ioc -Flaw "CVE-2026-105519" -Category "IIS crash" -Confidence "Low" -Source "Application log (event 1000)" -Timestamp $FirstCrash -Description "$($Crash.Count) w3wp.exe crash(es) since the start date" -Details "Microsoft: the bypass can crash the worker process (not specific)" -DedupKey "w3wp"
    }

    $Bug = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'; ID=1001; StartTime=$ArtifactStartDate} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match '0x0*3b\b|0x0*12e\b' })
    if ($Bug.Count -gt 0) {
        $FirstBug = ($Bug | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated
        Add-Ioc -Flaw "CVE-2026-145705" -Category "Bugcheck HTTP.sys" -Confidence "Low" -Source "System log (event 1001)" -Timestamp $FirstBug -Description "$($Bug.Count) bugcheck(s) 0x3B/0x12E: possible failed iis2bleed attempts" -Details "Correlate with the faulting driver (http.sys)" -DedupKey "bugcheck"
    }

    if ($IsExchange) {
        try {
            if (-not (Get-Command Get-TransportAgent -ErrorAction SilentlyContinue)) { Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction Stop }
            foreach ($Ag in @(Get-TransportAgent -ErrorAction Stop)) {
                $AgPath = [string]$Ag.AssemblyPath
                if ($AgPath -and $env:ExchangeInstallPath -and -not $AgPath.StartsWith($env:ExchangeInstallPath, [System.StringComparison]::OrdinalIgnoreCase)) {
                    Add-Ioc -Flaw "CVE-2026-142748 + CVE-2026-105519" -Category "Exchange persistence (transport agent)" -Confidence "Medium" -Source "Get-TransportAgent" -Timestamp $null -Description "Transport agent outside the Exchange folder: $($Ag.Identity)" -Details $AgPath -DedupKey $AgPath
                }
            }
        } catch {
            $Limitations.Add("transport agents could not be verified")
        }
    }

    $Mp = Get-MpPreference -ErrorAction SilentlyContinue
    if ($Mp) {
        foreach ($Ex in @((@($Mp.ExclusionPath) + @($Mp.ExclusionProcess)) | Where-Object { $_ -match 'Temporary ASP\.NET|w3wp\.exe|vbc\.exe|inetsrv' })) {
            Add-Ioc -Flaw "CVE-2026-142748" -Category "Exposure" -Confidence "Low" -Source "Defender (Get-MpPreference)" -Timestamp $null -Description "Defender exclusion: $Ex (Microsoft recommends removing it)" -DedupKey $Ex
        }
    }

    # IOCs derived from previous checks (not counted as proof: already taken into account in the verdict)
    if ($Result.CompiledVbFiles -gt 0) {
        Add-Ioc -Flaw "CVE-2026-142748 + CVE-2026-105519" -Category "ASP.NET compilation" -Confidence "High" -Source "Temporary ASP.NET Files" -Timestamp ($VbTimestampsLocal | Sort-Object | Select-Object -First 1) -Description "$($Result.CompiledVbFiles) .vb file(s) compiled by ASP.NET" -DedupKey "vb"
    }
    if ($Result.SuspiciousChildProcesses -gt 0) {
        Add-Ioc -Flaw "CVE-2026-142748 + CVE-2026-105519" -Category "Post-exploitation execution" -Confidence "High" -Source "Security 4688" -Timestamp $null -Description "$($Result.SuspiciousChildProcesses) malicious child process(es) of w3wp.exe" -DedupKey "w3wp-child"
    }
    if ($Result.MaliciousTask) {
        Add-Ioc -Flaw "CVE-2026-142748" -Category "Persistence" -Confidence "High" -Source "Task Scheduler" -Timestamp $null -Description "DeviceHealth scheduled task" -DedupKey "devicehealth"
    }
    if ($Result.ModifiedLocalAccounts -gt 0 -or $Result.SuspiciousServices -gt 0) {
        Add-Ioc -Flaw "CVE-2026-142748 + CVE-2026-105519" -Category "Persistence" -Confidence "Low" -Source "Security 4720/4732, System 7045" -Timestamp $null -Description "$($Result.ModifiedLocalAccounts) account(s)/group(s) and $($Result.SuspiciousServices) service(s) created or modified since the start date" -DedupKey "account-service"
    }
    if ($Result.ViewStateErrors -gt 0) {
        Add-Ioc -Flaw "CVE-2026-145705 + CVE-2026-105519" -Category "machineKey / ViewState" -Confidence "Low" -Source "Application log (event 1309)" -Timestamp $null -Description "$($Result.ViewStateErrors) ViewState validation error(s) (possible stolen keys)" -DedupKey "viewstate"
    }

    $PerCve = @{}
    foreach ($I in $IocList) {
        foreach ($C in ($I.Flaw -split '\s*\+\s*')) { $PerCve[$C] = 1 + [int]$PerCve[$C] }
    }
    $Result.IocPerFlaw = (($PerCve.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name) x$($_.Value)" }) -join ", ")
    $Result.IocDetails = @($IocList)
    $LimitText = if ($Limitations.Count -gt 0) { " - limits: " + ($Limitations -join ", ") } else { "" }
    if ($IocState.Proofs -gt 0) {
        $Result.StatusIoc = "COMPROMISED ($($IocState.Total) IOC(s) including $($IocState.Proofs) execution proof(s): $($Result.IocPerFlaw))$LimitText"
    } elseif ($IocState.Total -gt 0) {
        $Result.StatusIoc = "DETECTED ($($IocState.Total) IOC(s): $($Result.IocPerFlaw))$LimitText"
    } else {
        $Result.StatusIoc = "OK (no IOC)$LimitText"
    }

    # 10. Global verdict and approximate compromise time
    $KeyTheftConfirmed = ($Result.StatusKeyTheft -like "COMPROMISED*")
    $CompromiseProofs = $Result.CompiledVbFiles + $Result.PotentialWebshells + $Result.SuspiciousChildProcesses + ([int]$Result.MaliciousTask) + ([int]$KeyTheftConfirmed) + $IocState.Proofs
    $IsProtected = ($Result.PatchesInstalled -and $Result.RebootedAfterPatch)

    if ($CompromiseProofs -gt 0) {
        $Result.Verdict = "COMPROMISED"
        if ($CompromiseTimeline.Count -gt 0) {
            $FirstEvent = $CompromiseTimeline | Sort-Object Timestamp | Select-Object -First 1
            $TsLocal = $FirstEvent.Timestamp
            $Result.EstimatedCompromiseTime = "$($TsLocal.ToString('yyyy-MM-dd HH:mm:ss')) (local time) i.e. $($TsLocal.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) UTC - $($FirstEvent.Source)"
            if ($CoverageGap -and $LogDateMin -and $TsLocal.Date -ge $LogDateMin.Date) {
                $Result.EstimatedCompromiseTime += " - AT THE LATEST: logs before $($LogDateMin.ToString('yyyy-MM-dd')) are unavailable, the compromise may be earlier"
            }
            $FirstSeen = $IocList | Where-Object { $_.FirstSeen -and $_.FirstSeen -ne "N/A" } | Sort-Object FirstSeen | Select-Object -First 1
            if ($FirstSeen -and ($FirstSeen.FirstSeen -lt $TsLocal.ToString('yyyy-MM-dd HH:mm:ss'))) {
                $Result.EstimatedCompromiseTime += " - first indicator from all sources: $($FirstSeen.FirstSeen) ($($FirstSeen.Category))"
            }
        } else {
            $Result.EstimatedCompromiseTime = "UNKNOWN (Artifact without a usable timestamp)"
        }
    } elseif ($Result.LogAttempts -gt 0 -or $IocState.Total -gt 0 -or $Result.BypassRequests -gt 0 -or $Result.ViewStateErrors -gt 0 -or -not $IsProtected -or ($Result.StaticKeysFound -gt 0 -and -not $IsExchange)) {
        $Result.Verdict = "DETECTED"
    } else {
        $Result.Verdict = "OK"
    }

    # Recommended action
    $ToDo = [System.Collections.Generic.List[string]]::new()
    if ($Result.Verdict -eq "COMPROMISED") {
        if ($IsExchange) {
            $ToDo.Add("REINSTALL THE SERVER: key rotation is not supported by Microsoft on Exchange. Isolate it, keep the evidence, reinstall, then apply the patches")
        } else {
            $ToDo.Add("ISOLATE THE SERVER, keep the evidence, rebuild or restore from a clean state, apply the patches, then regenerate the machineKey values and secrets")
        }
    } else {
        if ($Result.StatusNetPatch -like "DETECTED*") { $ToDo.Add("INSTALL the .NET update (CVE-2026-142748)") }
        if ($Result.StatusIisPatch -like "DETECTED*") { $ToDo.Add("INSTALL the Windows IIS update (CVE-2026-105519)") }
        if ($Result.StatusReboot -like "DETECTED*") { $ToDo.Add("REBOOT the server (restarting IIS/pools is not enough)") }
        if ($DiagBad.Count -gt 0 -and -not $CoverageGap) { $ToDo.Add("CHECK log retention (see 2c)") }
        if ($CoverageGap) { $ToDo.Add("RECOVER the missing IIS logs (backup, SIEM, reverse proxy, WAF): the exposure period is not covered") }
        if ($IocState.Total -gt 0) { $ToDo.Add("ANALYZE the listed IOCs") }
    }
    $Result.RecommendedAction = if ($ToDo.Count -gt 0) { $ToDo -join " ; " } else { "NONE" }

    # 10b. Evidence collection on a COMPROMISED server (before any file remediation)
    if ($DoEvidence -and $Result.Verdict -eq "COMPROMISED") {
        try {
            New-IRFolder $EvRoot
            $EvStamp = Get-Date -Format "yyyyMMdd_HHmmss"
            $EvDir = Join-Path $EvRoot "Evidence_$($env:COMPUTERNAME)_$EvStamp"
            foreach ($Sub in "Details", "Logs", "EventLogs", "TempASPNET", "Webshells", "Config", "System") {
                New-Item -ItemType Directory -Path (Join-Path $EvDir $Sub) -Force | Out-Null
            }
            $EvState = @{ Used = [int64]0; Budget = [int64]$EvMaxMB * 1MB; Skipped = [System.Collections.Generic.List[string]]::new() }

            function Copy-Evidence {
                param([string]$Source, [string]$SubDir, [string]$NewName)
                $Fi = Get-Item -LiteralPath $Source -ErrorAction SilentlyContinue
                if (-not $Fi) { return }
                if ($EvState.Used + $Fi.Length -gt $EvState.Budget) { $EvState.Skipped.Add($Source); return }
                $Leaf = if ($NewName) { $NewName } else { $Fi.Name }
                $Dest = Join-Path (Join-Path $EvDir $SubDir) $Leaf
                if (Test-Path -LiteralPath $Dest) { $Dest = "$Dest.$([guid]::NewGuid().ToString('N').Substring(0,6))" }
                $In = $null; $Out = $null
                try {
                    $In = [System.IO.File]::Open($Source, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                    $Out = [System.IO.File]::Create($Dest)
                    $In.CopyTo($Out)
                    $EvState.Used += $Fi.Length
                } catch {
                    $EvState.Skipped.Add("$Source (error: $($_.Exception.Message))")
                } finally {
                    if ($Out) { $Out.Dispose() }
                    if ($In) { $In.Dispose() }
                }
            }
            function Get-FlatName { param([string]$Path) return ($Path -replace '[:\\/]', '_') }
            function Invoke-Step {
                param([string]$Name, [scriptblock]$Block)
                try { & $Block } catch { $EvState.Skipped.Add("STEP $Name : $($_.Exception.Message)") }
            }
            $Csv = @{ NoTypeInformation = $true; Encoding = "UTF8"; Delimiter = ";" }

            # Summary and details
            $Result | Select-Object * -ExcludeProperty LogsDetails, CompilationDetails, WebshellsDetails, ProcessDetails, PersistenceDetails, MachineKeysDetails, ViewStateDetails, IocDetails, QuarantineDetails, IpDetails |
                ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $EvDir "Details\summary.json") -Encoding UTF8
            foreach ($Pair in @(@("LogsDetails", "http_logs"), @("CompilationDetails", "aspnet_compilation"), @("WebshellsDetails", "webshells"), @("ProcessDetails", "w3wp_processes"), @("PersistenceDetails", "persistence"), @("MachineKeysDetails", "machinekeys_masked"), @("ViewStateDetails", "viewstate"), @("IocDetails", "ioc_per_flaw"), @("IpDetails", "sources_by_ip"), @("DiagLogs", "log_diagnostics"), @("RecentFilesDetails", "recent_sensitive_files"))) {
                $Data = @($Result.($Pair[0]) | Where-Object { $_ })
                if ($Data.Count -gt 0) { $Data | Export-Csv -LiteralPath (Join-Path $EvDir "Details\$($Pair[1]).csv") @Csv }
            }

            # Event logs (evtx) since the artifact start date
            $Q = "*[System[TimeCreated[@SystemTime>='" + $ArtifactStartDate.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z") + "']]]"
            foreach ($Ch in @("Security", "System", "Application", "Setup", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-PowerShell/Operational")) {
                Invoke-Step "evtx $Ch" {
                    $OutEvtx = Join-Path $EvDir ("EventLogs\" + ($Ch -replace '[\\/ ]', '_') + ".evtx")
                    & wevtutil.exe epl $Ch $OutEvtx "/q:$Q" /ow:true 2>$null | Out-Null
                    if (Test-Path -LiteralPath $OutEvtx) { $EvState.Used += (Get-Item -LiteralPath $OutEvtx).Length }
                    else { $EvState.Skipped.Add("evtx $Ch : export impossible") }
                }
            }

            # IIS / HTTPERR logs, newest first
            $Idx = 0
            foreach ($Lf in @($LogFilesToScan | Sort-Object LastWriteTime -Descending)) {
                $Idx++
                Copy-Evidence -Source $Lf.FullName -SubDir "Logs" -NewName ("{0:D3}_{1}" -f $Idx, $Lf.Name)
            }
            # ASP.NET compilation artifacts, candidate webshells (renamed .malware), configurations
            foreach ($Cf in @($Result.CompilationDetails)) { if ($Cf.FullName) { Copy-Evidence -Source $Cf.FullName -SubDir "TempASPNET" -NewName ((Get-FlatName $Cf.FullName)) } }
            foreach ($Wh in $WebShellAll) { Copy-Evidence -Source $Wh.Path -SubDir "Webshells" -NewName ("$($Wh.Confidence)_" + (Get-FlatName $Wh.Path) + ".malware") }
            foreach ($Cfg in @($ConfigFiles | Select-Object -Unique)) { Copy-Evidence -Source $Cfg -SubDir "Config" -NewName (Get-FlatName $Cfg) }
            Get-ChildItem -LiteralPath $EvRoot -Directory -Filter "KeyBackups_$($env:COMPUTERNAME)_*" -ErrorAction SilentlyContinue | ForEach-Object {
                Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $EvDir "Config") -Recurse -Force -ErrorAction SilentlyContinue
            }

            # System snapshot (each command is independent)
            Invoke-Step "processes" { Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate | Export-Csv -LiteralPath (Join-Path $EvDir "System\processes.csv") @Csv }
            Invoke-Step "services" { Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, StartName, PathName | Export-Csv -LiteralPath (Join-Path $EvDir "System\services.csv") @Csv }
            Invoke-Step "TCP connections" { Get-NetTCPConnection -ErrorAction Stop | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Export-Csv -LiteralPath (Join-Path $EvDir "System	cp_connections.csv") @Csv }
            Invoke-Step "scheduled tasks" { Get-ScheduledTask -ErrorAction Stop | Select-Object TaskPath, TaskName, State, @{N = "Actions"; E = { (@($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" })) -join " | " }} | Export-Csv -LiteralPath (Join-Path $EvDir "System\scheduled_tasks.csv") @Csv }
            Invoke-Step "local accounts" { Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, LastLogon, PasswordLastSet, Description | Export-Csv -LiteralPath (Join-Path $EvDir "System\local_accounts.csv") @Csv }
            Invoke-Step "local administrators" { Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource | Export-Csv -LiteralPath (Join-Path $EvDir "System\local_administrators.csv") @Csv }
            Invoke-Step "DNS cache" { Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, Name, Type, Data | Export-Csv -LiteralPath (Join-Path $EvDir "System\dns_cache.csv") @Csv }
            Invoke-Step "malicious task" {
                foreach ($Mt in @($MaliciousTask)) {
                    if ($Mt) { Export-ScheduledTask -TaskName $Mt.TaskName -TaskPath $Mt.TaskPath -ErrorAction Stop | Set-Content -LiteralPath (Join-Path $EvDir "System\task_$($Mt.TaskName).xml") -Encoding UTF8 }
                }
            }
            Invoke-Step "hosts file" {
                $HostsFile = Join-Path $env:WINDIR "System32\drivers\etc\hosts"
                if (Test-Path -LiteralPath $HostsFile) { Copy-Item -LiteralPath $HostsFile -Destination (Join-Path $EvDir "System\hosts.txt") -Force }
            }

            if ($EvState.Skipped.Count -gt 0) {
                $EvState.Skipped | Set-Content -LiteralPath (Join-Path $EvDir "FILES_NOT_COLLECTED.txt") -Encoding UTF8
            }
            Get-ChildItem -LiteralPath $EvDir -Recurse -File | Get-FileHash -Algorithm SHA256 |
                Select-Object Hash, @{N = "File"; E = { $_.Path.Substring($EvDir.Length + 1) }} |
                Export-Csv -LiteralPath (Join-Path $EvDir "SHA256_MANIFEST.csv") @Csv

            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $Zip = "$EvDir.zip"
            [System.IO.Compression.ZipFile]::CreateFromDirectory($EvDir, $Zip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
            if ((Test-Path -LiteralPath $Zip) -and (Get-Item -LiteralPath $Zip).Length -gt 0) {
                $ZipHash = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash
                "$ZipHash  $(Split-Path $Zip -Leaf)" | Set-Content -LiteralPath "$Zip.sha256" -Encoding ASCII
                Remove-Item -LiteralPath $EvDir -Recurse -Force
                $Result.EvidenceZip = $Zip
                $Result.EvidencePath = "$Zip (SHA256 $ZipHash)"
            } else {
                $Result.EvidencePath = "$EvDir (ZIP creation failed, folder kept)"
            }
        } catch {
            $Result.EvidencePath = "Evidence collection FAILED: $($_.Exception.Message)"
        }
    }

    # 11. Remediation actions
    $RemActions = [System.Collections.Generic.List[string]]::new()

    # Webshell quarantine: move to C:\IR with the .malware extension, SHA256 manifest
    if ($DoQuarantine -and $WebShellAll.Count -gt 0) {
        $Targets = @($WebShellAll | Where-Object { $_.Confidence -eq "High" })
        if ($Targets.Count -gt 0) {
            New-IRFolder $EvRoot
            $QStamp = Get-Date -Format "yyyyMMdd_HHmmss"
            $QList = [System.Collections.Generic.List[PSObject]]::new()
            foreach ($T in $Targets) {
                $Src = Get-Item -LiteralPath $T.Path -ErrorAction SilentlyContinue
                if (-not $Src) { continue }
                $Sha = (Get-FileHash -LiteralPath $Src.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                $Sha8 = if ($Sha) { $Sha.Substring(0, 8) } else { [guid]::NewGuid().ToString("N").Substring(0, 8) }
                $Dest = Join-Path $EvRoot "$($Src.Name).malware"
                if (Test-Path -LiteralPath $Dest) { $Dest = Join-Path $EvRoot "$($Src.Name).$Sha8.malware" }
                $Owner = (Get-Acl -LiteralPath $Src.FullName -ErrorAction SilentlyContinue).Owner
                try {
                    Move-Item -LiteralPath $Src.FullName -Destination $Dest -Force -ErrorAction Stop
                    $State = "MOVED"
                } catch {
                    $State = "FAILED: $($_.Exception.Message)"
                    $Dest = ""
                }
                $QList.Add([PSCustomObject]@{
                    Server           = $env:COMPUTERNAME
                    QuarantineDate   = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                    State              = $State
                    OriginalPath     = $T.Path
                    QuarantinePath = $Dest
                    SHA256            = $Sha
                    Size            = $Src.Length
                    Created          = $Src.CreationTime
                    Modified      = $Src.LastWriteTime
                    Owner      = $Owner
                    Confidence         = $T.Confidence
                    Reason             = $T.Reason
                })
            }
            $QList | Export-Csv -LiteralPath (Join-Path $EvRoot "Quarantine_$($env:COMPUTERNAME)_$QStamp.csv") -NoTypeInformation -Encoding UTF8 -Delimiter ";"
            $Result.QuarantineDetails = @($QList)
            $QuarantinedCount = @($QList | Where-Object { $_.State -eq "MOVED" }).Count
            $RemActions.Add("QUARANTINE: $QuarantinedCount/$($QList.Count) webshell(s) moved to $EvRoot (.malware)")
        }
    }

    # Persistence: export then disable the DeviceHealth task
    if ($DoRemediateKeys -and $MaliciousTask) {
        New-IRFolder $EvRoot
        $TStamp = Get-Date -Format "yyyyMMdd_HHmmss"
        foreach ($Mt in @($MaliciousTask)) {
            Export-ScheduledTask -TaskName $Mt.TaskName -TaskPath $Mt.TaskPath -ErrorAction SilentlyContinue | Set-Content -LiteralPath (Join-Path $EvRoot "Task_$($Mt.TaskName)_$($env:COMPUTERNAME)_$TStamp.xml") -Encoding UTF8
            Disable-ScheduledTask -InputObject $Mt -ErrorAction SilentlyContinue | Out-Null
        }
        $RemActions.Add("PERSISTENCE: DeviceHealth task exported then disabled")
    }
    if ($DoRemediateKeys -and -not $IsPatched) {
        $RemActions.Add("ROTATION DEFERRED: apply both patches and reboot first")
    } elseif ($DoRemediateKeys -and $IsExchange) {
        $RemActions.Add("ROTATION NOT PERFORMED ON EXCHANGE (not supported by Microsoft)$(if ($Result.StatusKeyTheft -like 'COMPROMISED*') { ' : SERVER REINSTALLATION REQUIRED' })")
    } elseif ($KeysRotatedCount -gt 0) {
        if (Get-Module WebAdministration) {
            Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | ForEach-Object { Restart-WebAppPool -Name $_.Name -ErrorAction SilentlyContinue }
        }
        $RemActions.Add("$KeysRotatedCount web.config file(s) updated + IIS pools recycled")
    }
    if ($DoIsolate -and $Result.Verdict -eq "COMPROMISED") {
        iisreset /stop | Out-Null
        $RemActions.Add("CONTAINMENT: IIS service stopped (iisreset /stop)")
    }
    if ($RemActions.Count -gt 0) {
        $Result.StatusRemediation = ($RemActions -join " | ")
    }

    [System.GC]::Collect()

    return $Result
}

# =========================================================
# DISPLAY FUNCTION: ONE LINE PER CHECK
# =========================================================
function Write-CheckLine {
    param([string]$Label, [string]$Value)
    $Color = "Green"
    if ($Value -like "COMPROMISED*" -or $Value -like "*CONTAINMENT*" -or $Value -like "*REINSTALLATION*" -or $Value -like "REINSTALL*" -or $Value -like "ISOLATE*") { $Color = "Red" }
    elseif ($Value -like "DETECTED*" -or $Value -like "ROTATION*" -or $Value -like "INSTALL*" -or $Value -like "REBOOT*" -or $Value -like "ANALYZE*" -or $Value -like "RECOVER*" -or $Value -like "CHECK*") { $Color = "Yellow" }
    elseif ($Value -like "UNKNOWN*" -or $Value -eq "NOT REQUESTED") { $Color = "DarkGray" }

    Write-Host ("  {0,-34} : " -f $Label) -NoNewline
    Write-Host $Value -ForegroundColor $Color
}

# =========================================================
# EXECUTION ACROSS THE FLEET AND SHELL OUTPUT (TEXT OR JSON)
# =========================================================
if (-not $Json) {
    Write-Host "`n=====================================================================" -ForegroundColor Cyan
    Write-Host "   INVOKE-IISVERDICT (AUDIT & REMEDIATION) - $($FinalServerList.Count) SERVER(S)" -ForegroundColor Cyan
    Write-Host "=====================================================================" -ForegroundColor Cyan
}

$AllResults = [System.Collections.Generic.List[PSObject]]::new()

# -WhatIf does not cross WinRM: state-changing actions are explicitly neutralized
$ApplyRemediate = [bool]$Remediate
$ApplyIsolate   = [bool]$IsolateIfCompromised
$ApplyQuarantine = [bool]$Quarantine -or $ApplyRemediate
$ApplyEvidence  = -not $NoEvidence
if ($WhatIfPreference) {
    $ApplyRemediate = $false
    $ApplyQuarantine = $false
    $ApplyIsolate = $false
    $ApplyEvidence = $false
    $WhatIfPreference = $false
    if (-not $Json) { Write-Warning "-WhatIf mode: audit only, no remediation, evidence collection or IIS stop." }
}

$SessionOpt = New-PSSessionOption -MaximumReceivedDataSizePerCommand 500MB -MaximumReceivedObjectSize 200MB -ErrorAction SilentlyContinue

$ArgsList = @($StartDate, $ApplyRemediate, [bool]$SharedFarm, $SharedKeysPair, $ApplyIsolate, $MaxDetailsPerCategory, $ArtifactStartDate, $ApplyEvidence, $EvidenceRoot, $EvidenceMaxMB, $ApplyQuarantine)

function Test-LocalTarget {
    param([string]$Name)
    return ($Name -eq $env:COMPUTERNAME -or $Name -eq "$env:COMPUTERNAME.$env:USERDNSDOMAIN" -or $Name -eq "localhost" -or $Name -eq "127.0.0.1")
}

# Remote servers are audited in parallel (WinRM jobs); the local server is audited in the meantime
$RemoteServers = @($FinalServerList | Where-Object { -not (Test-LocalTarget $_) })
$LocalServers  = @($FinalServerList | Where-Object { Test-LocalTarget $_ })
$ResultByServer = @{}
$ErrorByServer  = @{}
$RemoteJob = $null

if ($RemoteServers.Count -gt 0) {
    if (-not $Json) { Write-Host "`nAuditing $($RemoteServers.Count) remote server(s) in parallel (ThrottleLimit $ThrottleLimit)..." -ForegroundColor Cyan }
    $JobParams = @{
        ComputerName  = $RemoteServers
        ScriptBlock   = $DefScriptBlock
        ArgumentList  = $ArgsList
        SessionOption = $SessionOpt
        ThrottleLimit = $ThrottleLimit
        AsJob         = $true
        ErrorAction   = "Stop"
    }
    if ($Credential) { $JobParams.Credential = $Credential }
    try {
        $RemoteJob = Invoke-Command @JobParams
    } catch {
        foreach ($Rs in $RemoteServers) { $ErrorByServer[$Rs] = $_.Exception.Message }
    }
}

foreach ($Ls in $LocalServers) {
    if (-not $Json) { Write-Host "`nAuditing the local server ($Ls)..." -ForegroundColor Cyan }
    try { $ResultByServer[$Ls] = & $DefScriptBlock @ArgsList } catch { $ErrorByServer[$Ls] = $_.Exception.Message }
}

if ($RemoteJob) {
    $TotalJobs = @($RemoteJob.ChildJobs).Count
    while (@($RemoteJob.ChildJobs | Where-Object { $_.State -in "Running", "NotStarted" }).Count -gt 0) {
        $DoneJobs = $TotalJobs - @($RemoteJob.ChildJobs | Where-Object { $_.State -in "Running", "NotStarted" }).Count
        Write-Progress -Activity "Parallel audit" -Status "$DoneJobs / $TotalJobs server(s) completed" -PercentComplete ([int](100 * $DoneJobs / [Math]::Max(1, $TotalJobs)))
        Start-Sleep -Seconds 2
    }
    Write-Progress -Activity "Parallel audit" -Completed
    foreach ($Child in $RemoteJob.ChildJobs) {
        $JobHost = $Child.Location
        if ($Child.State -eq "Failed") {
            $ErrorByServer[$JobHost] = [string]$Child.JobStateInfo.Reason.Message
        } else {
            $ResultByServer[$JobHost] = @(Receive-Job -Job $Child -ErrorAction SilentlyContinue)
        }
    }
    Remove-Job -Job $RemoteJob -Force -ErrorAction SilentlyContinue
}

foreach ($CleanComp in $FinalServerList) {
    if (-not $Json) { Write-Host "`n[$CleanComp]" -ForegroundColor White -NoNewline }
    try {
        $IsLocalTarget = Test-LocalTarget $CleanComp
        if ($ErrorByServer.ContainsKey($CleanComp)) { throw $ErrorByServer[$CleanComp] }
        $Res = $ResultByServer[$CleanComp]
        if ($null -eq $Res) { throw "No result received from the server" }
        # Keeps only the result object (any stray output is discarded)
        $Res = @($Res | Where-Object { $_ -and $_.PSObject.Properties["StatusNetPatch"] })[-1]
        if (-not $Res) { throw "Empty or unreadable result" }

        if ($RetrieveEvidence -and $Res.EvidenceZip) {
            try {
                New-Item -ItemType Directory -Path $ReportRoot -Force | Out-Null
                if ($IsLocalTarget) {
                    Copy-Item -LiteralPath $Res.EvidenceZip -Destination $ReportRoot -Force
                } else {
                    $SessParams = @{ ComputerName = $CleanComp; SessionOption = $SessionOpt; ErrorAction = "Stop" }
                    if ($Credential) { $SessParams.Credential = $Credential }
                    $Sess = New-PSSession @SessParams
                    Copy-Item -FromSession $Sess -Path $Res.EvidenceZip -Destination $ReportRoot -Force
                    Remove-PSSession $Sess
                }
                $Res.EvidencePath += " | local copy in $ReportRoot"
            } catch {
                $Res.EvidencePath += " | retrieval failed: $($_.Exception.Message)"
            }
        }
        $AllResults.Add($Res)

        if (-not $Json) {
            Write-Host " ($($Res.ServerRole))" -ForegroundColor Cyan
            Write-CheckLine -Label "1a. .NET patch (142748)"          -Value $Res.StatusNetPatch
            Write-CheckLine -Label "1b. IIS patch (105519)"           -Value $Res.StatusIisPatch
            Write-CheckLine -Label "1c. Reboot"                       -Value $Res.StatusReboot
            Write-CheckLine -Label "2b. IIS bypass traces (105519)"   -Value $Res.StatusIisBypass
            Write-CheckLine -Label "2. IIS/HTTPERR log attempts"      -Value $Res.StatusAttempts
            Write-CheckLine -Label "2c. Log retention"                -Value $Res.StatusLogRetention
            $DgParts = foreach ($Grp in @($Res.DiagLogs | Where-Object { $_ -and $_.Files -gt 0 } | Group-Object Type)) {
                $Mn = ($Grp.Group | Sort-Object Oldest | Select-Object -First 1).Oldest
                $Mx = ($Grp.Group | Sort-Object Newest | Select-Object -Last 1).Newest
                $Nb = ($Grp.Group | Measure-Object Files -Sum).Sum
                $D1 = [datetime]::ParseExact($Mn, 'yyyy-MM-dd', $null).ToString('MM-dd')
                $D2 = [datetime]::ParseExact($Mx, 'yyyy-MM-dd', $null).ToString('MM-dd')
                "{0} {1}-{2} ({3} file(s))" -f $Grp.Name, $D1, $D2, $Nb
            }
            if ($DgParts) { Write-Host ("    " + ($DgParts -join " | ")) -ForegroundColor DarkGray }
            $DgMissing = @($Res.DiagLogs | Where-Object { $_ -and $_.IisFields -match 'query:ABSENT|ip:ABSENT|status:ABSENT' })
            if ($DgMissing.Count -gt 0) { Write-Host ("    /!\ missing IIS logging fields (query, IP or status): {0}" -f (($DgMissing | ForEach-Object { $_.Folder }) -join ", ")) -ForegroundColor Yellow }
            if ($Res.LogWarning) { Write-Host ("  /!\ {0}" -f $Res.LogWarning) -ForegroundColor Yellow }
            Write-CheckLine -Label "3. Key theft (Val/DecKey)"        -Value $Res.StatusKeyTheft
            Write-CheckLine -Label "4. ASP.NET compilation (.vb)"     -Value $Res.StatusCompilation
            Write-CheckLine -Label "5. Webshells in web directories"  -Value $Res.StatusWebshells
            Write-CheckLine -Label "5b. Recent sensitive files"    -Value $Res.StatusRecentFiles
            Write-CheckLine -Label "6. w3wp.exe child processes"      -Value $Res.StatusProcesses
            Write-CheckLine -Label "7. Persistence (DeviceHealth)"    -Value $Res.StatusPersistence
            Write-CheckLine -Label "8. Local accounts & services"     -Value $Res.StatusAccountsServices
            Write-CheckLine -Label "9. machineKey configuration"      -Value $Res.StatusMachineKey
            Write-CheckLine -Label "10. ViewState errors (1309)"      -Value $Res.StatusViewState
            Write-CheckLine -Label "11. Remediation actions"          -Value $Res.StatusRemediation
            Write-CheckLine -Label "12. IOCs (all flaws)"             -Value $Res.StatusIoc
            $IocShown = 0
            foreach ($I in @($Res.IocDetails | Sort-Object @{E = { switch ($_.Confidence) { "High" { 0 } "Medium" { 1 } default { 2 } } }}, Flaw)) {
                if ($IocShown -ge 25) { Write-Host ("      ... {0} more IOC(s) (see -Json or -ExportCsv)" -f (@($Res.IocDetails).Count - 25)) -ForegroundColor DarkGray; break }
                $IocColor = switch ($I.Confidence) { "High" { "Red" } "Medium" { "Yellow" } default { "DarkGray" } }
                $IocWhen = if ($I.FirstSeen -ne "N/A") { " - $($I.FirstSeen)" } else { "" }
                Write-Host ("    [{0}] ({1}) {2} : {3} x{4}{5}" -f $I.Flaw, $I.Confidence, $I.Category, $I.Description, $I.Occurrences, $IocWhen) -ForegroundColor $IocColor
                $IocShown++
            }
            Write-CheckLine -Label "12b. Request source IPs"          -Value $Res.StatusSourceIps
            $IpShownRows = @($Res.IpDetails)
            if ($IpShownRows.Count -gt 0) { Write-Host ("    (times are in the server local time: {0})" -f $Res.TimeZoneLabel) -ForegroundColor DarkGray }
            if ($IpShownRows.Count -gt 0) {
                Write-Host ("    {0,-39} {1,-33} {2,6} {3,7}  {4,-26} {5,-19}  {6,-19}" -f "SOURCE IP", "FLAW(S)", "REQ.", "HTTP200", "HTTP CODES", "FIRST REQUEST", "LAST REQUEST") -ForegroundColor White
                foreach ($IpRow in ($IpShownRows | Select-Object -First 20)) {
                    $IpColor = if ([int]$IpRow.Http200 -gt 0) { "Red" } else { "Yellow" }
                    $CodesTxt = [string]$IpRow.HttpCodes
                    if ($CodesTxt.Length -gt 26) { $CodesTxt = $CodesTxt.Substring(0, 23) + "..." }
                    Write-Host ("    {0,-39} {1,-33} {2,6} {3,7}  {4,-26} {5,-19}  {6,-19}" -f $IpRow.IP, $IpRow.Flaws, $IpRow.Requests, $IpRow.Http200, $CodesTxt, $IpRow.FirstRequest, $IpRow.LastRequest) -ForegroundColor $IpColor
                }
                if ($IpShownRows.Count -gt 20) { Write-Host ("      ... {0} more IP(s) (see -Json or -ExportCsv)" -f ($IpShownRows.Count - 20)) -ForegroundColor DarkGray }
            }
            Write-CheckLine -Label ">> SERVER GLOBAL VERDICT"         -Value $Res.Verdict
            Write-CheckLine -Label ">> RECOMMENDED ACTION"            -Value $Res.RecommendedAction
            if ($Res.EvidencePath -ne "None") { Write-CheckLine -Label ">> EVIDENCE ARCHIVE"               -Value $Res.EvidencePath }
            if ($Res.Verdict -eq "COMPROMISED") {
                Write-Host ("  {0,-34} : " -f ">> ESTIMATED COMPROMISE TIME") -NoNewline
                Write-Host $Res.EstimatedCompromiseTime -ForegroundColor Red
            }
        }

    } catch {
        if (-not $Json) { Write-Host " (Connection failed)" -ForegroundColor DarkGray }
        $ErrObj = [PSCustomObject]@{
            Server                   = $CleanComp
            ServerRole               = "UNKNOWN"
            StatusConnection           = "WinRM failure: $($_.Exception.Message)"
            StatusNetPatch            = "UNKNOWN"
            StatusIisPatch            = "UNKNOWN"
            StatusReboot              = "UNKNOWN"
            StatusIisBypass           = "UNKNOWN"
            StatusIoc                 = "UNKNOWN"
            StatusSourceIps           = "UNKNOWN"
            StatusRecentFiles     = "UNKNOWN"
            StatusLogRetention            = "UNKNOWN"
            TimeZoneLabel             = ""
            LogWarning         = ""
            IpDetails                 = @()
            DiagLogs                  = @()
            RecentFilesDetails    = @()
            IocPerFlaw              = ""
            RecommendedAction         = "UNKNOWN"
            EvidencePath            = "None"
            EvidenceZip               = $null
            IocDetails                = @()
            QuarantineDetails        = @()
            StatusAttempts          = "UNKNOWN"
            StatusKeyTheft             = "UNKNOWN"
            StatusCompilation         = "UNKNOWN"
            StatusWebshells           = "UNKNOWN"
            StatusProcesses           = "UNKNOWN"
            StatusPersistence         = "UNKNOWN"
            StatusAccountsServices     = "UNKNOWN"
            StatusMachineKey          = "UNKNOWN"
            StatusViewState           = "UNKNOWN"
            StatusRemediation         = "UNKNOWN"
            EstimatedCompromiseTime = "N/A"
            Verdict                   = "UNKNOWN"
            LogsDetails               = @()
            CompilationDetails             = @()
            WebshellsDetails          = @()
            ProcessDetails              = @()
            PersistenceDetails        = @()
            MachineKeysDetails        = @()
            ViewStateDetails          = @()
        }
        $AllResults.Add($ErrObj)
        if (-not $Json) {
            Write-CheckLine -Label "WinRM connection"           -Value "UNKNOWN ($($_.Exception.Message))"
            Write-CheckLine -Label ">> SERVER GLOBAL VERDICT"   -Value "UNKNOWN"
        }
    }
}

if (-not $Json -and $SharedKeysPair) {
    Write-Host "`n[SHARED FARM MODE] XML tag applied on eligible servers:" -ForegroundColor Yellow
    Write-Host "<machineKey validationKey=`"$($SharedKeysPair.ValidationKey)`" decryptionKey=`"$($SharedKeysPair.DecryptionKey)`" validation=`"HMACSHA256`" decryption=`"AES`" />" -ForegroundColor White
}

# =========================================================
# CONDITIONAL CSV EXPORT OF ARTIFACTS (-ExportCsv)
# =========================================================
if ($ExportCsv) {
    New-Item -ItemType Directory -Path $ReportRoot -Force | Out-Null

    $AllResults | Select-Object Server, ServerRole, Verdict, EstimatedCompromiseTime, StatusNetPatch, StatusIisPatch, StatusReboot, StatusIisBypass, StatusAttempts, StatusKeyTheft, StatusCompilation, StatusWebshells, StatusProcesses, StatusPersistence, StatusAccountsServices, StatusMachineKey, StatusViewState, StatusRemediation, StatusIoc, StatusSourceIps, StatusRecentFiles, StatusLogRetention, TimeZoneLabel, LogWarning, IocPerFlaw, RecommendedAction, EvidencePath, StatusConnection |
        Export-Csv -Path "$ReportRoot\0_FLEET_SUMMARY.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';'

    $AllLogs = $AllResults.LogsDetails | Where-Object { $_ }
    if ($AllLogs) { $AllLogs | Export-Csv -Path "$ReportRoot\1_HTTP_LOG_DETAILS.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllCompil = $AllResults.CompilationDetails | Where-Object { $_ }
    if ($AllCompil) { $AllCompil | Export-Csv -Path "$ReportRoot\2_ASPNET_COMPILATION_DETAILS.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllWebshells = $AllResults.WebshellsDetails | Where-Object { $_ }
    if ($AllWebshells) { $AllWebshells | Export-Csv -Path "$ReportRoot\3_WEBSHELL_DETAILS.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllProcs = $AllResults.ProcessDetails | Where-Object { $_ }
    if ($AllProcs) { $AllProcs | Export-Csv -Path "$ReportRoot\4_W3WP_PROCESS_DETAILS.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllPersist = $AllResults.PersistenceDetails | Where-Object { $_ }
    if ($AllPersist) { $AllPersist | Export-Csv -Path "$ReportRoot\5_PERSISTENCE_ACCOUNTS_DETAILS.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllKeys = $AllResults.MachineKeysDetails | Where-Object { $_ }
    if ($AllKeys) { $AllKeys | Export-Csv -Path "$ReportRoot\6_MACHINEKEY_AUDIT.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllIoc = $AllResults.IocDetails | Where-Object { $_ }
    if ($AllIoc) { $AllIoc | Export-Csv -Path "$ReportRoot\8_IOC_PER_FLAW.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllIp = $AllResults.IpDetails | Where-Object { $_ }
    if ($AllIp) { $AllIp | Export-Csv -Path "$ReportRoot\10_SOURCES_BY_IP.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllDiag = $AllResults.DiagLogs | Where-Object { $_ }
    if ($AllDiag) { $AllDiag | Export-Csv -Path "$ReportRoot\11_LOG_DIAGNOSTICS.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllRecent = $AllResults.RecentFilesDetails | Where-Object { $_ }
    if ($AllRecent) { $AllRecent | Export-Csv -Path "$ReportRoot\12_RECENT_SENSITIVE_FILES.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllQuarantine = $AllResults.QuarantineDetails | Where-Object { $_ }
    if ($AllQuarantine) { $AllQuarantine | Export-Csv -Path "$ReportRoot\9_WEBSHELL_QUARANTINE.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }

    $AllViewState = $AllResults.ViewStateDetails | Where-Object { $_ }
    if ($AllViewState) { $AllViewState | Export-Csv -Path "$ReportRoot\7_VIEWSTATE_ERRORS.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }
}

# =========================================================
# FINAL OUTPUT (SUMMARY JSON OR CONSOLE FOOTER)
# =========================================================
if ($Json) {
    $ShellSummaryJson = foreach ($R in $AllResults) {
        [PSCustomObject]@{
            Server                   = $R.Server
            ServerRole               = $R.ServerRole
            WinRMConnection           = $R.StatusConnection
            NetPatch142748           = $R.StatusNetPatch
            IisPatch105519           = $R.StatusIisPatch
            Reboot                   = $R.StatusReboot
            IisBypassTraces105519    = $R.StatusIisBypass
            IisLogAttempts           = $R.StatusAttempts
            KeyTheft                 = $R.StatusKeyTheft
            AspNetVbCompilation      = $R.StatusCompilation
            WebDirectoryWebshells    = $R.StatusWebshells
            W3wpChildProcesses       = $R.StatusProcesses
            DeviceHealthPersistence  = $R.StatusPersistence
            LocalAccountsAndServices = $R.StatusAccountsServices
            MachineKeyConfiguration  = $R.StatusMachineKey
            ViewStateErrors1309      = $R.StatusViewState
            RemediationActions       = $R.StatusRemediation
            LogCoverageWarning      = $R.LogWarning
            LogRetention             = $R.StatusLogRetention
            LogDiagnostics           = @($R.DiagLogs | Where-Object { $_ } | Select-Object Type, Folder, Files, Oldest, Newest, SizeMB, IisFields, Observation)
            RecentSensitiveFiles     = $R.StatusRecentFiles
            ServerTimeZone           = $R.TimeZoneLabel
            SourcesByIP              = @($R.IpDetails | Select-Object IP, Flaws, Requests, Http200, HttpCodes, FirstRequest, LastRequest)
            IocPerFlaw              = $R.IocPerFlaw
            DetectedIocs             = @($R.IocDetails | Select-Object Flaw, Category, Confidence, Source, FirstSeen, LastSeen, Occurrences, Proof, Description, Details)
            GlobalVerdict            = $R.Verdict
            RecommendedAction         = $R.RecommendedAction
            EvidenceArchive          = $R.EvidencePath
            WebshellQuarantine       = @($R.QuarantineDetails | Select-Object State, OriginalPath, QuarantinePath, SHA256)
            EstimatedCompromiseTime = $R.EstimatedCompromiseTime
        }
    }

    @($ShellSummaryJson) | ConvertTo-Json -Depth 5
} else {
    Write-Host "`n=====================================================================" -ForegroundColor Cyan
    if ($ExportCsv) {
        Write-Host "CSV exports saved in: $ReportRoot" -ForegroundColor White
    } else {
        Write-Host "Console mode only (no CSV file generated). Add -ExportCsv to export the artifacts." -ForegroundColor DarkGray
    }
    Write-Host "=====================================================================`n" -ForegroundColor Cyan
}
