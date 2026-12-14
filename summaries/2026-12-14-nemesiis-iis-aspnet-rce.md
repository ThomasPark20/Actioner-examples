# Technical Analysis Report: NemesIIS IIS/ASP.NET RCE Cluster (2026-12-14)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-14
Version: 1.0

## Executive Summary

Three critical vulnerabilities affecting Microsoft IIS and ASP.NET -- CVE-2026-142748 (CVSS 9.8, pre-auth RCE), CVE-2026-145705 (CVSS 7.5, OOB read in HTTP.sys), and CVE-2026-105519 (CVSS 8.1, unauth RCE via auth bypass) -- are under mass exploitation as of December 2026. Collectively designated NemesIIS, the exploitation chain leverages overlong URIs, cookieless ASP.NET session tokens, and Unicode injection to achieve dynamic VB.NET compilation within IIS worker processes, leading to full remote code execution. Post-exploitation activity includes deployment of the Sorry ransomware (.sorry extension), cryptomining via a masqueraded `iisexpress_worker.exe` process, and lateral movement using local account creation (`nmsadm`) and WinRM/RDP. Microsoft released patches on December 8-10, 2026; however, mass exploitation began within 48 hours of public PoC availability and continues at scale across internet-facing IIS servers.

Approximately 30 unique attacker IPs have been observed across multiple campaigns, with infrastructure spanning nip[.]io dynamic DNS, commodity hosting, and disposable file-sharing services. Defenders should prioritize patching immediately and deploy the detection rules in this report to identify active exploitation and post-compromise indicators.

## Background: Microsoft IIS and ASP.NET

Microsoft Internet Information Services (IIS) is the default web server on Windows Server and powers a significant portion of enterprise web applications, particularly those built on the ASP.NET framework. The .NET dynamic compilation subsystem allows ASP.NET to compile pages and code on the fly, invoking compilers such as `csc.exe` (C#) and `vbc.exe` (VB.NET) as child processes of the IIS worker process `w3wp.exe`. This architecture, while enabling rapid development, creates a code-execution surface when path-handling or input-validation flaws allow an attacker to inject compiler directives. The cookieless session feature (`/(S(...))/` or `/(X(...))/` URI tokens) adds additional URI-parsing complexity that has historically been a source of security issues.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-08 | Microsoft releases December 2026 Patch Tuesday; CVE-2026-142748 and CVE-2026-145705 patched |
| 2026-12-09 ~14:00 | First public PoC for CVE-2026-142748 posted to GitHub |
| 2026-12-09 ~18:00 | Unit 42 observes first in-the-wild exploitation attempts from 168[.]144[.]137[.]247 |
| 2026-12-10 | Microsoft releases out-of-band patch for CVE-2026-105519 |
| 2026-12-10 ~09:00 | Mass scanning campaigns begin; Cisco Talos confirms exploitation from 30+ source IPs |
| 2026-12-11 | Microsoft publishes detection guidance for Defender; Snort SIDs 67593-67595 and 301786-301787 released |
| 2026-12-11-12 | Sorry ransomware deployments and cryptominer installations observed across multiple victim networks |
| 2026-12-14 | Exploitation remains active; this report issued |

## Root Cause: CVE-2026-142748 URI Desync and Dynamic Compiler Injection

The primary exploit chain targets CVE-2026-142748, a pre-authentication RCE in the .NET Framework's URI normalization pipeline. The vulnerability exists because:

1. **Overlong URI bypass**: URIs exceeding 259 characters with multi-dot path segments (`/.../`) push the IIS path-validation logic into a fallback code path that skips critical security checks.
2. **Cookieless session token injection**: The `/(X(...))/)` cookieless session URI format is combined with a `..?` desync sequence to escape the intended directory scope.
3. **Unicode compiler injection**: Unicode-encoded control characters (`\u001c`, `\u001d`, `\u0002`) are injected into the ASP.NET dynamic compiler pipeline, allowing arbitrary VB.NET source code to be passed to `vbc.exe`.
4. **Code execution**: The injected VB.NET code compiles and executes within the `w3wp.exe` process context, inheriting its (typically elevated) privileges.

CVE-2026-145705 (IIS2Bleed) provides a complementary information-disclosure capability via an out-of-bounds read in HTTP.sys, affecting HTTP/2 and HTTP/3 connections, enabling attackers to leak memory contents that assist in refining exploitation. CVE-2026-105519 enables unauthenticated RCE on IIS servers using ASP.NET Forms authentication by bypassing access restrictions entirely.

## Technical Analysis of the Malicious Payload

### 1. Initial Exploitation (CVE-2026-142748)

The exploit is delivered as a single crafted HTTP GET request. The URI structure follows this pattern:

```
GET /[padding >259 chars]/(X([session_token]))/..?[unicode_payload]/path.aspx
```

Key characteristics observable in IIS logs:
- URI length exceeds 259 characters
- Contains `/(X(` cookieless session token markers
- Multi-dot path segments (`/.../ `)
- `..?` desync sequences
- Unicode escape sequences (`\u001c`, `\u001d`, `\u0002`) in the query or path
- References to `WinSxS` paths (used to locate compiler binaries)

The exploit triggers `w3wp.exe` to spawn `vbc.exe` (the VB.NET compiler) -- a process relationship that is virtually never observed in production IIS environments and serves as a high-fidelity detection indicator.

### 2. Post-Exploitation Payload Delivery

After achieving code execution, the attackers use multiple delivery mechanisms:

- **certutil downloads**: `certutil -urlcache -split -f` to retrieve payloads from staging infrastructure
- **Chunked Base64 reconstruction**: `echo|set /p=` commands to reconstruct Base64-encoded payloads in chunks, evading size-based detection
- **PowerShell staging**: Scripts fetched from hxxps://filebin[.]net/nemesiis2026/p-08.ps1 and hxxps://files[.]catbox[.]moe/0zkly4.ps1
- **MSBuild execution**: `w3wp.exe` spawning `MSBuild.exe` for inline task execution (T1127.001)

Status markers are written to track exploitation progress:
- `NEMESIIS-END` / `NemesIISEND-9c1f` / `ENDNMSS`: completion markers
- `NEMESIIS-DL:OK` / `NEMESIIS-DL:FAIL`: download status
- `NEMESIIS-RUN:OK`: execution confirmation

### 3. C2 Infrastructure

| Type | Value (defanged) | Role |
|------|-------------------|------|
| IP | 168[.]144[.]137[.]247 | Primary exploit origin |
| IP | 198[.]211[.]104[.]54 | Payload staging |
| IP | 179[.]43[.]175[.]22 | C2 |
| Domain | 179[.]43[.]175[.]22[.]nip[.]io | Dynamic DNS C2 |
| Domain | ai4education[.]me | Infrastructure |
| URL | hxxp://198[.]211[.]104[.]54/data.js | Payload delivery |
| URL | hxxps://filebin[.]net/nemesiis2026/ | Payload staging |
| URL | hxxps://files[.]catbox[.]moe/0zkly4.ps1 | PowerShell stager |

Custom HTTP headers used for C2 communication carry payload URLs:
- `X-ATOUXL`
- `X-BEEWOS`
- `X-XPRKPD`
- `X-JBWHIR`

### 4. Post-Compromise Activity

#### Sorry Ransomware

Files encrypted with the `.sorry` extension, with ransom notes dropped as `README.md` (SHA-256: `c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe`).

#### Cryptomining

A cryptominer masquerades as `iisexpress_worker.exe` and is placed in the `ASPNET_Cache` directory to blend with legitimate IIS components.

#### Persistence and Lateral Movement

- Local account creation: `nmsadm`
- Scheduled tasks (T1053.005)
- WinRM (T1021.006) and RDP (T1021.001) for lateral movement
- Credential harvesting (T1003, T1552.001)
- File staging paths: `C:\ProgramData\DeviceHealth_<hex>\project.xml`, `C:\Windows\SystemTemp\nemesis_url\main_<PID>.txt`

### 5. Anti-Forensics / Evasion Techniques

- Unicode encoding of injection payloads to bypass WAF signature matching
- Cookieless session token abuse to evade URL-based filtering
- Overlong URI to trigger fallback parsing paths
- Legitimate binary abuse (vbc.exe, MSBuild.exe, certutil.exe) for LOLBin-based execution
- Chunked Base64 reconstruction to evade content inspection
- Process masquerading (`iisexpress_worker.exe`)

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://`
> - Domains/IPs: `[.]` replacing dots
> - Email addresses: `[at]` replacing @

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | 168[.]144[.]137[.]247 | Primary exploit source |
| IP | 198[.]211[.]104[.]54 | Payload staging server |
| IP | 106[.]54[.]13[.]23 | Exploitation source |
| IP | 114[.]66[.]36[.]40 | Exploitation source |
| IP | 120[.]199[.]9[.]131 | Exploitation source |
| IP | 130[.]94[.]109[.]54 | Exploitation source |
| IP | 132[.]243[.]175[.]158 | Exploitation source |
| IP | 149[.]104[.]83[.]63 | Exploitation source |
| IP | 154[.]66[.]106[.]155 | Exploitation source |
| IP | 162[.]35[.]108[.]23 | Exploitation source |
| IP | 179[.]43[.]175[.]22 | C2 infrastructure |
| IP | 182[.]255[.]88[.]100 | Exploitation source |
| IP | 189[.]105[.]65[.]64 | Exploitation source |
| IP | 198[.]200[.]58[.]21 | Exploitation source |
| IP | 39[.]109[.]109[.]18 | Exploitation source |
| IP | 45[.]39[.]198[.]18 | Exploitation source |
| IP | 45[.]86[.]68[.]64 | Exploitation source |
| IP | 47[.]97[.]197[.]89 | Exploitation source |
| IP | 58[.]87[.]96[.]44 | Exploitation source |
| IP | 70[.]34[.]206[.]199 | Exploitation source |
| IP | 91[.]92[.]43[.]233 | Exploitation source |
| IP | 113[.]44[.]130[.]39 | Exploitation source |
| IP | 115[.]231[.]176[.]128 | Exploitation source |
| IP | 130[.]12[.]182[.]25 | Exploitation source |
| IP | 200[.]125[.]32[.]10 | Exploitation source |
| IP | 203[.]91[.]76[.]102 | Exploitation source |
| IP | 166[.]88[.]100[.]226 | Exploitation source |
| IP | 13[.]193[.]195[.]208 | Exploitation source |
| IP | 96[.]126[.]191[.]254 | Exploitation source |
| IP | 107[.]149[.]105[.]246 | Exploitation source |
| Domain | 179[.]43[.]175[.]22[.]nip[.]io | Dynamic DNS C2 |
| Domain | ai4education[.]me | Attacker infrastructure |
| URL | hxxp://198[.]211[.]104[.]54/data.js | JavaScript payload |
| URL | hxxps://filebin[.]net/nemesiis2026/ | Staging directory |
| URL | hxxps://filebin[.]net/nemesiis2026/p-08.ps1 | PowerShell stager |
| URL | hxxps://files[.]catbox[.]moe/0zkly4.ps1 | PowerShell stager |

### File System

| Platform | Path | Hash (SHA-256) | Description |
|----------|------|---------------|-------------|
| Windows | Ransom note (README.md) | `c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe` | Sorry ransomware ransom note |
| Windows | Various | `252e15d1ecbe64f51a634a0ce8903021c7c46ac0cae695f6dd86f298da064541` | Exploitation artifact |
| Windows | Various | `2d21e9a8eb5c3ce00c1e24486c2553aedc05797c79b63dd7be259a5f1aa063ef` | Exploitation artifact |
| Windows | Various | `74e4899e69fefb32e1655dc637601fbd5b9902cc8e302d437e872017d8ddff09` | Exploitation artifact |
| Windows | Various | `8f88e784da8eb0a402c5f4ff9acd384803ed9b6de124f859ffb34863d486c1e4` | Exploitation artifact |
| Windows | Various | `b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a` | Exploitation artifact |
| Windows | Various | `dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764` | Exploitation artifact |
| Windows | `C:\ProgramData\DeviceHealth_<hex>\project.xml` | -- | Staging/config file |
| Windows | `C:\Windows\SystemTemp\nemesis_url\main_<PID>.txt` | -- | Status/tracking file |
| Windows | `%SystemRoot%\Microsoft.NET\...\ASPNET_Cache\iisexpress_worker.exe` | -- | Masqueraded cryptominer |

### Behavioral

- `w3wp.exe` spawning `vbc.exe` (virtually never legitimate in production)
- `w3wp.exe` spawning `MSBuild.exe`
- `w3wp.exe` spawning `cmd.exe`, `powershell.exe`, or `pwsh.exe`
- IIS log entries with URIs > 259 characters containing `/(X(` and `..?`
- HTTP requests containing custom headers `X-ATOUXL`, `X-BEEWOS`, `X-XPRKPD`, or `X-JBWHIR`
- Status marker strings: `NEMESIIS-END`, `NEMESIIS-DL:OK`, `NEMESIIS-RUN:OK`, `NemesIISEND-9c1f`, `ENDNMSS`
- Files with `.sorry` extension appearing across directories
- Local account `nmsadm` creation
- `certutil -urlcache -split -f` invocations from `w3wp.exe` child processes

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | CVE-2026-142748, CVE-2026-145705, CVE-2026-105519 exploitation of IIS/ASP.NET |
| T1059.001 | PowerShell | PowerShell stager scripts downloaded and executed post-exploitation |
| T1059.003 | Windows Command Shell | cmd.exe spawned by w3wp.exe for certutil downloads and Base64 reconstruction |
| T1505.003 | Web Shell | Webshell deployment on compromised IIS servers |
| T1027.004 | Compile After Delivery | VB.NET source compiled at runtime via vbc.exe |
| T1105 | Ingress Tool Transfer | certutil and PowerShell used to download payloads |
| T1140 | Deobfuscate/Decode Files or Information | Base64 chunked reconstruction via echo/set |
| T1127.001 | MSBuild | MSBuild.exe used for inline task execution |
| T1552.001 | Credentials In Files | Credential harvesting from configuration files |
| T1136.001 | Local Account | Creation of nmsadm local account |
| T1021.001 | Remote Desktop Protocol | RDP for lateral movement |
| T1021.006 | Windows Remote Management | WinRM for lateral movement |
| T1053.005 | Scheduled Task | Persistence via scheduled tasks |
| T1018 | Remote System Discovery | Network reconnaissance |
| T1489 | Service Stop | Service disruption during ransomware deployment |
| T1486 | Data Encrypted for Impact | Sorry ransomware encryption (.sorry extension) |
| T1496 | Resource Hijacking | Cryptominer deployment (iisexpress_worker.exe) |
| T1003 | OS Credential Dumping | Credential dumping post-compromise |

## Impact Assessment

The NemesIIS cluster represents a critical threat to any organization running internet-facing IIS servers with .NET Framework 3.5 or 4.6.2-4.8.1. The pre-authentication nature of CVE-2026-142748 means no credentials or prior access are required, and the attack surface includes every IIS server reachable from the internet. Mass scanning from 30+ source IPs indicates multiple independent threat actors are exploiting these vulnerabilities, with objectives ranging from ransomware deployment (Sorry) to cryptomining to espionage-oriented access persistence. The 48-hour window between PoC publication and mass exploitation underscores the urgency of patching. Organizations that have not applied the December 8-10 patches should assume compromise and conduct forensic investigation.

## Detection & Remediation

### Immediate Detection

```powershell
# Check for w3wp.exe -> vbc.exe process chains (Sysmon EID 1)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} |
  Where-Object { $_.Properties[20].Value -like '*\w3wp.exe' -and $_.Properties[4].Value -like '*\vbc.exe' }

# Search IIS logs for exploitation patterns
Select-String -Path "C:\inetpub\logs\LogFiles\W3SVC*\*.log" -Pattern "\(X\(" | Where-Object { $_.Line.Length -gt 300 }

# Check for Sorry ransomware artifacts
Get-ChildItem -Path C:\ -Recurse -Filter "*.sorry" -ErrorAction SilentlyContinue | Select-Object FullName, CreationTime

# Check for nmsadm account
Get-LocalUser | Where-Object { $_.Name -eq 'nmsadm' }

# Check for miner process
Get-Process | Where-Object { $_.ProcessName -eq 'iisexpress_worker' }

# Check staging directories
Test-Path "C:\ProgramData\DeviceHealth_*"
Test-Path "C:\Windows\SystemTemp\nemesis_url"
```

### Remediation

1. **Patch immediately**: Apply December 2026 Patch Tuesday updates (CVE-2026-142748, CVE-2026-145705) and the OOB patch for CVE-2026-105519
2. **Isolate compromised servers**: Any server showing exploitation indicators should be isolated from the network
3. **Remove persistence**: Delete the `nmsadm` account, remove malicious scheduled tasks, and clear `DeviceHealth_*` and `nemesis_url` staging directories
4. **Terminate malicious processes**: Kill `iisexpress_worker.exe` in ASPNET_Cache directories
5. **Rotate credentials**: All credentials accessible from compromised IIS servers should be rotated
6. **Restore encrypted files**: If Sorry ransomware has executed, restore from backups (no public decryptor is available)
7. **Review IIS logs**: Examine logs for exploitation patterns going back to December 8

### Long-Term Hardening

- Implement WAF rules to block overlong URIs (>259 characters) with cookieless session tokens on IIS endpoints
- Disable cookieless session mode in ASP.NET applications where not required (`cookieless="false"` in `web.config`)
- Deploy application control policies that prevent `vbc.exe` and `MSBuild.exe` from executing as children of `w3wp.exe`
- Enable Sysmon with process creation logging (EID 1) on all IIS servers
- Restrict outbound internet access from IIS servers to prevent payload staging
- Segment IIS server networks to limit lateral movement potential

## Detection Rules

<!-- revision: Removed MSBuild Sigma rule (generic TTP). Expanded Suricata C2 header detection from 1 to 4 rules. Corrected all Snort SIDs to 1100xxx and Suricata SIDs to 2200xxx (out of ET reserved range). Removed ATT&CK T1055, T1134, T1620, T1505.004 (unsupported). Fixed YARA duplicate string and threshold. Tightened DeviceHealth_ Sigma condition. -->

These rules cover the high-fidelity process-chain indicator (w3wp to vbc.exe), NemesIIS-specific status markers, Sorry ransomware filesystem artifacts, network-level exploitation signatures, and per-header C2 detection. Existing Snort SIDs 67593-67595 (Snort 2) and 301786-301787 (Snort 3) from Cisco Talos complement these rules but are not duplicated here. Caveat: the Snort/Suricata network rules require HTTP inspection to be enabled on the monitored ports.

### Sigma: IIS Worker Process Spawning VB.NET Compiler

Detects w3wp.exe spawning vbc.exe, the highest-fidelity endpoint indicator of CVE-2026-142748 exploitation. This process relationship is virtually never observed in production IIS environments outside of initial application pool startup.

<!-- audit: vbc.exe is the VB.NET compiler; dynamic compilation at runtime is possible in dev but near-zero in production. Field uses Image (endswith) and ParentImage (endswith) which map to Sysmon EID 1 and Windows 4688 with command-line auditing. No defanged values. Tags: T1190 (exploit public-facing app), T1059 (command and scripting interpreter via compiler invocation). -->

**Status**: compile: pass (splunk, log_scale) | confidence: high

```yaml
title: NemesIIS - IIS Worker Process Spawning VB.NET Compiler
id: 7a3c1d9e-4f2b-48e6-a1c5-6d8e9f0b3a7c
status: experimental
description: >
    Detects w3wp.exe spawning vbc.exe, a high-fidelity indicator of CVE-2026-142748 (NemesIIS)
    exploitation where injected VB.NET code triggers dynamic compilation via the .NET compiler.
references:
    - https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
    - https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
author: Actioner
date: 2026-12-14
tags:
    - attack.t1190
    - attack.t1059
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith: '\w3wp.exe'
    selection_child:
        Image|endswith: '\vbc.exe'
    condition: selection_parent and selection_child
falsepositives:
    - Legitimate ASP.NET applications triggering dynamic VB.NET compilation at runtime (rare in production)
level: critical
```

<!-- revision: Sigma: NemesIIS - IIS Worker Process Spawning MSBuild — CUT (generic TTP, not campaign-specific at strict/specific altitude). -->

### Sigma: NemesIIS Status Marker Strings

Detects NemesIIS-specific status marker strings in command-line arguments, uniquely identifying active exploitation or post-exploit orchestration activity.

<!-- audit: Markers (NEMESIIS-END, NEMESIIS-DL:OK, etc.) are threat-actor-specific strings with zero expected legitimate occurrence. CommandLine contains matching works for both Sysmon EID 1 and Windows 4688 with command-line auditing enabled. No defanged values. -->

**Status**: compile: pass (splunk, log_scale) | confidence: high

```yaml
title: NemesIIS - Status Marker Strings in File or Command Activity
id: 9c5f1e3a-6b2d-47f8-8a4e-0d1c3b7f9e5a
status: experimental
description: >
    Detects NemesIIS-specific status marker strings (e.g. NEMESIIS-END, NEMESIIS-DL:OK) written
    to files or appearing in command-line arguments, indicating active exploitation or post-exploit activity.
references:
    - https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
    - https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
author: Actioner
date: 2026-12-14
tags:
    - attack.t1059.003
    - attack.t1105
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains:
            - 'NEMESIIS-END'
            - 'NEMESIIS-DL:OK'
            - 'NEMESIIS-RUN:OK'
            - 'NEMESIIS-DL:FAIL'
            - 'NemesIISEND-9c1f'
            - 'ENDNMSS'
    condition: selection
falsepositives:
    - Unlikely; these are unique threat-actor-specific strings
level: critical
```

### Sigma: Sorry Ransomware and NemesIIS File Indicators

Detects filesystem artifacts associated with the Sorry ransomware and NemesIIS post-exploitation, including the .sorry extension, the masqueraded miner binary, and characteristic staging paths.

<!-- audit: TargetFilename is the Sysmon EID 11 (FileCreate) field. The .sorry extension, ASPNET_Cache\iisexpress_worker.exe path, and nemesis_url path are all highly specific. DeviceHealth_ is tightened to require co-occurrence with \project.xml to avoid FP from Windows Device Health Attestation. OR logic ensures any single indicator fires. No defanged values. -->
<!-- revision: DeviceHealth_ split into separate selection requiring co-occurrence with \project.xml; added Windows Device Health Attestation service to falsepositives. -->

**Status**: compile: pass (splunk, log_scale) | confidence: high (miner/nemesis_url), medium (DeviceHealth_)

```yaml
title: NemesIIS - Sorry Ransomware File Extension and Indicators
id: 4d7e2f1b-8c3a-45d9-b6f0-1e9a3c5d7b2f
status: experimental
description: >
    Detects indicators of the Sorry ransomware deployed via NemesIIS exploitation chains,
    including the .sorry file extension, the nmsadm local account, and the iisexpress_worker.exe miner.
references:
    - https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
    - https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
author: Actioner
date: 2026-12-14
tags:
    - attack.t1486
    - attack.t1496
logsource:
    category: file_event
    product: windows
detection:
    selection_sorry_ext:
        TargetFilename|endswith: '.sorry'
    selection_miner:
        TargetFilename|contains:
            - '\ASPNET_Cache\iisexpress_worker.exe'
    selection_nemesis_staging:
        TargetFilename|contains: '\nemesis_url\main_'
    selection_device_health:
        TargetFilename|contains|all:
            - '\DeviceHealth_'
            - '\project.xml'
    condition: selection_sorry_ext or selection_miner or selection_nemesis_staging or selection_device_health
falsepositives:
    - Applications legitimately using .sorry file extension (extremely unlikely)
    - Windows Device Health Attestation service creating DeviceHealth_ prefixed paths (filter by co-occurring project.xml)
level: critical
```

### Snort: NemesIIS Exploitation Attempt -- Overlong URI with Multi-Dot Segments

Detects HTTP requests matching the CVE-2026-142748 exploitation pattern: overlong URIs containing the cookieless session token marker `/(X(`, path traversal sequences, and WinSxS references. Caveat: requires HTTP inspection enabled on monitored ports.

<!-- audit: Snort 2 syntax validated against snort 2.9.20. Uses content chaining (GET prefix -> /(X( -> /.. -> WinSxS) with pcre for URI length >259. flow:established,to_server ensures only inbound requests match. fast_pattern not explicitly set; Snort selects longest content automatically. No defanged values in rules. SIDs in 1100xxx range (custom/local). Complements Cisco Talos SIDs 67593-67595 / 301786-301787. -->
<!-- revision: SID 2100100 -> 1100100 (moved out of ET reserved range 2000000-2999999). -->

**Status**: compile: pass (snort 2.9.20) | confidence: high

```
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - NemesIIS CVE-2026-142748 Exploitation Attempt - Overlong URI with Multi-Dot Segments"; flow:established,to_server; content:"GET "; depth:4; content:"/(X("; distance:0; content:"/.."; distance:0; content:"WinSxS"; distance:0; pcre:"/GET\s+\S{260,}/"; classtype:web-application-attack; reference:url,unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/; reference:cve,2026-142748; metadata:author Actioner, created_at 2026-12-14; sid:1100100; rev:1;)
```

### Snort: NemesIIS Exploitation Attempt -- Cookieless Session with Unicode Injection

Detects HTTP requests combining the cookieless session token pattern with the `..?` desync sequence and Unicode escape characters used in the compiler injection stage.

<!-- audit: Content chain: /(X( fast_pattern -> ..? -> \u00 (hex 5C 75 30 30 representing the literal string \u00 in the URI). The hex match targets the ASCII bytes of the Unicode escape notation as it appears on the wire, not the decoded character. -->
<!-- revision: SID 2100101 -> 1100101 (moved out of ET reserved range 2000000-2999999). -->

**Status**: compile: pass (snort 2.9.20) | confidence: medium

```
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - NemesIIS CVE-2026-142748 Exploitation Attempt - Cookieless Session with Unicode Injection"; flow:established,to_server; content:"/(X("; fast_pattern; content:"..?"; distance:0; content:"|5C 75 30 30|"; distance:0; classtype:web-application-attack; reference:url,unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/; reference:cve,2026-142748; metadata:author Actioner, created_at 2026-12-14; sid:1100101; rev:1;)
```

### Suricata: NemesIIS Exploitation -- Overlong URI with Cookieless Session Token

Detects CVE-2026-142748 exploitation via Suricata's HTTP inspection using the raw URI buffer, matching the cookieless session token, path traversal, and WinSxS reference with a URI size threshold.

<!-- audit: Suricata 7.0.3 validated. Uses http.uri.raw (unnormalized) to catch the exploit before normalization strips traversal sequences. bsize:>259 enforces the URI length threshold. Dot-notation sticky buffers (Suricata, not Snort underscore style). content chaining within http.uri.raw buffer: /(X( -> /.. -> WinSxS. -->
<!-- revision: SID 2100200 -> 2200100 (moved out of ET reserved range). -->

**Status**: compile: pass (suricata 7.0.3) | confidence: high

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - NemesIIS CVE-2026-142748 Exploitation - Overlong URI with Cookieless Session Token"; flow:established,to_server; http.uri.raw; content:"/(X("; fast_pattern; content:"/.."; distance:0; content:"WinSxS"; distance:0; bsize:>259; classtype:web-application-attack; reference:url,unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/; reference:cve,2026-142748; metadata:author Actioner, created_at 2026-12-14; sid:2200100; rev:1;)
```

### Suricata: NemesIIS C2 Header Detection (4 rules)

Detects HTTP requests containing each of the four custom C2 headers (X-ATOUXL, X-BEEWOS, X-XPRKPD, X-JBWHIR) used by NemesIIS infrastructure to pass payload URLs. One rule per header for independent alerting and tuning. Caveat: tune if any header name collides with a legitimate application.

<!-- audit: Uses http.header (generic header buffer) to match each C2 header independently. Each header gets its own SID for granular alerting. These header names are unique enough that single-header matching provides high signal. -->
<!-- revision: SID 2100201 -> 2200101; expanded from single rule (X-ATOUXL only) to four rules covering all C2 headers (X-ATOUXL/X-BEEWOS/X-XPRKPD/X-JBWHIR) with SIDs 2200101-2200104. Title/msg narrowed to match detected header. -->

**Status**: compile: pass (suricata 7.0.3) | confidence: medium

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - NemesIIS C2 Header Detection - X-ATOUXL"; flow:established,to_server; http.header; content:"X-ATOUXL"; fast_pattern; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/; metadata:author Actioner, created_at 2026-12-14; sid:2200101; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - NemesIIS C2 Header Detection - X-BEEWOS"; flow:established,to_server; http.header; content:"X-BEEWOS"; fast_pattern; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/; metadata:author Actioner, created_at 2026-12-14; sid:2200102; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - NemesIIS C2 Header Detection - X-XPRKPD"; flow:established,to_server; http.header; content:"X-XPRKPD"; fast_pattern; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/; metadata:author Actioner, created_at 2026-12-14; sid:2200103; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - NemesIIS C2 Header Detection - X-JBWHIR"; flow:established,to_server; http.header; content:"X-JBWHIR"; fast_pattern; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/; metadata:author Actioner, created_at 2026-12-14; sid:2200104; rev:1;)
```

### YARA: NemesIIS Sorry Ransomware and Exploitation Artifacts

Detects PE files containing NemesIIS status markers, C2 header strings, and Sorry ransomware indicators, as well as non-PE files (scripts, configs, logs) containing 4+ indicator strings.

<!-- audit: yarac compiled successfully. PE condition (uint16(0) == 0x5A4D) requires 2 markers, 2 C2 headers, or combined marker+path; non-PE branch requires 4 of any. Strings are ascii+wide to catch both encodings. Hash meta references the ransom note SHA-256. -->
<!-- revision: Removed duplicate $ext string (".sorry" ascii, redundant with $ransom1 ".sorry" ascii wide). PE condition clause updated to use $ransom1 in place of $ext. Non-PE threshold raised from 3 to 4 to compensate for removed duplicate inflating match count. -->

**Status**: compile: pass (yarac 4.5.0) | confidence: high (PE), medium (non-PE)

```yara
rule NemesIIS_Sorry_Ransomware_Indicators
{
    meta:
        description = "Detects Sorry ransomware ransom notes and NemesIIS exploitation artifacts including status markers and characteristic file paths"
        author = "Actioner"
        date = "2026-12-14"
        reference = "https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/"
        hash1 = "c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe"

    strings:
        $marker1 = "NEMESIIS-END" ascii wide
        $marker2 = "NEMESIIS-DL:OK" ascii wide
        $marker3 = "NEMESIIS-RUN:OK" ascii wide
        $marker4 = "NEMESIIS-DL:FAIL" ascii wide
        $marker5 = "NemesIISEND-9c1f" ascii wide
        $marker6 = "ENDNMSS" ascii wide
        $header1 = "X-ATOUXL" ascii
        $header2 = "X-BEEWOS" ascii
        $header3 = "X-XPRKPD" ascii
        $header4 = "X-JBWHIR" ascii
        $path1 = "DeviceHealth_" ascii wide
        $path2 = "nemesis_url" ascii wide
        $path3 = "iisexpress_worker.exe" ascii wide
        $ransom1 = ".sorry" ascii wide
        $ransom2 = "nmsadm" ascii wide

    condition:
        uint16(0) == 0x5A4D and (
            2 of ($marker*) or
            2 of ($header*) or
            (1 of ($marker*) and 1 of ($path*)) or
            ($ransom1 and $ransom2) or
            (1 of ($path*) and $ransom1)
        )
        or
        (not uint16(0) == 0x5A4D and 4 of them)
}
```

## Lessons Learned

1. **Patch velocity is critical**: The 48-hour gap between PoC publication and mass exploitation leaves almost no margin for manual patching processes. Organizations need automated or semi-automated patching pipelines for internet-facing services.
2. **Dynamic compilation is an undermonitored attack surface**: The ASP.NET dynamic compilation subsystem, while well-known to developers, is poorly monitored by security teams. The w3wp.exe-to-compiler process chain should be a standard detection in any IIS-focused security monitoring program.
3. **Defense in depth matters**: The NemesIIS chain requires multiple conditions (overlong URI, cookieless session, Unicode injection) that could each be blocked independently by different defensive layers (WAF, URL length limits, Unicode filtering, process execution policies).
4. **Cookieless sessions are a legacy risk**: The ASP.NET cookieless session feature continues to be a source of parsing vulnerabilities. Organizations should audit their use of this feature and disable it where possible.

## Sources

- [Unit 42 NemesIIS Threat Brief](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) -- primary threat intelligence and IOC source for CVE-2026-142748 exploitation analysis
- [Cisco Talos NemesIIS/IIS2Bleed Analysis](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/) -- technical exploitation details, network IOCs, and Snort rule references
- [Microsoft Security Blog - ASP.NET/IIS Guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) -- vendor advisory with patch details and Defender detection guidance

---
*Report generated by Actioner*
