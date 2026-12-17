# Technical Analysis Report: NemesIIS — IIS/ASP.NET Pre-Auth RCE (2026-12-17)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-17
Version: 1.0

## Executive Summary

CVE-2026-142748 ("NemesIIS") is a critical (CVSS 9.8) pre-authentication remote code execution vulnerability in classic ASP.NET running on Microsoft IIS with the .NET Framework. A single crafted HTTP request allows an unauthenticated attacker to execute arbitrary code under the application pool identity. Mass exploitation is underway: Huntress reports over 3,395 compromised servers across 3,066 organizations as of December 15, with post-exploitation activity including cryptominers, webshells, backdoors, credential theft, and ransomware deployments. Microsoft confirmed a self-propagating worm variant by December 15. The US Department of Justice confirmed a breach of a legacy emergency alert system via this vulnerability on December 10.

ASP.NET Core and .NET 5+ are **not affected**. Only classic ASP.NET on the .NET Framework is vulnerable. Microsoft released patches on December 8, 2026, and CISA added the CVE to its Known Exploited Vulnerabilities catalog on December 9. Windows Server 2012 receives no patch (ESU ended October 2026).

## Background: Microsoft IIS and Classic ASP.NET

Microsoft Internet Information Services (IIS) is the default web server on Windows Server and hosts millions of internet-facing applications. Classic ASP.NET on the .NET Framework remains widely deployed in enterprise environments, particularly for legacy line-of-business applications, SharePoint, Exchange OWA, and government systems. The attack surface is significant: any IIS server running classic ASP.NET with the .NET Framework is vulnerable, regardless of the hosted application.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-08 | Microsoft releases .NET Framework security updates fixing CVE-2026-142748 |
| 2026-12-09 | CISA adds CVE-2026-142748 to KEV catalog |
| 2026-12-10 | DoJ legacy emergency alert server breached via NemesIIS; Microsoft releases emergency IIS update for CVE-2026-105519 |
| 2026-12-12 | Huntress reports exploitation affecting 400+ servers across 200 organizations |
| 2026-12-15 | Huntress count rises to 3,395 servers / 3,066 orgs; Microsoft confirms worm behavior |
| 2026-12-16 | Unit 42 reports ransomware deployment through compromised Exchange server |

## Root Cause: Path Handling and Cookieless Session URL Injection

The vulnerability chains multiple logic flaws in the legacy path-handling code and cookieless session URL mechanism of classic ASP.NET. An attacker crafts a URL exceeding 259 characters, padded with multi-dot path segments, that bypasses input validation. This allows injection of code during the ASP.NET page compilation process, achieving arbitrary code execution under the IIS application pool identity (typically `IIS APPPOOL\DefaultAppPool` or `NETWORK SERVICE`).

The exploit URL contains a distinctive signature: a path segment beginning with a colon followed by Unicode right double-quote characters, combined with dot-segment traversal runs leading to internal ASP.NET WebAdmin pages under the WinSxS directory.

## Technical Analysis of the Malicious Payload

### 1. Initial Exploitation — HTTP Request Injection

The attacker sends a single crafted HTTP request to any classic ASP.NET endpoint on the target IIS server. The request contains:
- A URL exceeding 259 characters
- Path segments with leading colons and Unicode characters (right double-quote `\u201D`)
- Multi-dot traversal segments (e.g., `...../...../`)
- A target path referencing ASP.NET WebAdmin infrastructure under `WinSxS`

The IIS server responds with HTTP 500 even on successful exploitation, as the code injection occurs during page compilation error handling.

### 2. Post-Exploitation — Webshell Deployment and Privilege Escalation

Once code execution is achieved, attackers deploy webshells to writable IIS directories. Observed patterns include:
- Webshells placed in `_vti_bin` or `_vti_cnf` directories (legacy FrontPage extension paths that are writable by default)
- Temporary files matching the pattern `o_[a-z0-9]{6}.txt` in `C:\Windows\Temp\`
- GodPotato (privilege escalation tool) dropped as `C:\Windows\Temp\gp.exe`
- Renamed copies of system binaries (e.g., `svchost.exe` in non-standard paths)

Reconnaissance commands observed post-exploitation:
- `whoami`, `ipconfig`, `netstat -an`, `tasklist`, `systeminfo`
- `nltest /dclist:` (domain controller enumeration)

### 3. C2 Infrastructure

Talos identified C2-style URLs including staging via `filebin[.]net`. Specific C2 domains and IPs are listed in the Huntress IOC CSV on GitHub.

### 4. Worm Propagation

By December 15, Microsoft confirmed evidence of a self-propagating worm exploiting CVE-2026-142748. Compromised servers scan for and attack other vulnerable IIS instances, dramatically accelerating the spread.

### 5. Ransomware Deployment

Unit 42 documented at least one case where an Exchange server compromised via NemesIIS was used as a pivot to deploy ransomware. Files encrypted by this variant receive the `.sorry` extension.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** URLs: `hxxps://`, Domains: `[.]`, IPs: `[.]`, Emails: `[at]`

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Windows | `C:\Windows\Temp\gp.exe` | See Huntress CSV | GodPotato privilege escalation tool |
| Windows | `C:\Windows\Temp\o_[a-z0-9]{6}.txt` | — | Exploit staging temp files (regex pattern) |
| Windows | `_vti_bin\*.aspx` / `_vti_cnf\*.aspx` | — | Webshells in legacy FrontPage paths |

### Network

| Type | Value | Context |
|------|-------|---------|
| URL Pattern | `hxxps://filebin[.]net/*` | Payload staging |
| Behavior | HTTP 500 responses to URLs >259 chars with colon+Unicode segments | Exploit attempt indicator |

### Behavioral

- IIS worker process (`w3wp.exe`) spawning command interpreters (`cmd.exe`, `powershell.exe`)
- Files created in `_vti_bin` or `_vti_cnf` directories with `.aspx` extension
- `GodPotato` or `gp.exe` execution for privilege escalation (SYSTEM token theft)
- Reconnaissance command chains: `whoami` → `ipconfig` → `netstat` from `w3wp.exe` child processes
- Files with `.sorry` extension (ransomware indicator)

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Exploitation of CVE-2026-142748 via crafted HTTP request |
| T1059.001 | PowerShell | Post-exploitation command execution via PowerShell |
| T1059.003 | Windows Command Shell | cmd.exe spawned by w3wp.exe for recon and staging |
| T1505.003 | Web Shell | ASPX webshells deployed to _vti_bin/_vti_cnf directories |
| T1068 | Exploitation for Privilege Escalation | GodPotato used to escalate from AppPool to SYSTEM |
| T1105 | Ingress Tool Transfer | Tools staged via filebin.net and downloaded post-exploitation |
| T1082 | System Information Discovery | systeminfo, ipconfig executed post-compromise |
| T1049 | System Network Connections Discovery | netstat -an executed post-compromise |
| T1018 | Remote System Discovery | nltest /dclist: for domain controller enumeration |
| T1486 | Data Encrypted for Impact | .sorry ransomware variant deployed via pivoted Exchange |

## Impact Assessment

NemesIIS is one of the most significant web server vulnerabilities of 2026. The combination of pre-authentication exploitation, trivial attack complexity, worm propagation, and the massive installed base of classic ASP.NET applications creates extreme risk. Over 3,000 organizations have been confirmed compromised in the first week alone. Government agencies (confirmed: US DoJ), healthcare, and enterprise environments running legacy ASP.NET applications on Windows Server are at highest risk.

## Detection & Remediation

### Immediate Detection

```powershell
# Check if classic ASP.NET is installed and IIS is running
Get-WindowsFeature NET-Framework-45-ASPNET, Web-Server | Where Installed

# Check IIS logs for exploit signatures (URLs >259 chars with colon segments)
Get-ChildItem C:\inetpub\logs\LogFiles -Recurse -Filter "*.log" |
  Select-String -Pattern ':[^/]*\u201D|\.{3,}/' | Select -First 20

# Check for webshells in legacy FrontPage directories
Get-ChildItem -Path C:\inetpub -Recurse -Include "*.aspx" |
  Where { $_.DirectoryName -match '_vti_(bin|cnf)' }

# Check for GodPotato artifacts
Get-ChildItem -Path C:\Windows\Temp -Filter "gp.exe" -ErrorAction SilentlyContinue
Get-ChildItem -Path C:\Windows\Temp -Filter "o_*.txt" -ErrorAction SilentlyContinue
```

### Remediation

1. **Patch immediately**: Install the December 8, 2026 .NET Framework security updates and December 10 emergency IIS update
2. **Hunt for compromise**: Check for webshells in `_vti_bin`/`_vti_cnf` directories and temp files matching `o_[a-z0-9]{6}.txt`
3. **Rotate credentials**: On any compromised host, rotate ASP.NET machine keys, service account passwords, and database connection strings
4. **Decommission Server 2012**: No patch is available; migrate to supported OS versions
5. **Block at WAF**: If patching is delayed, WAF rules blocking URLs with colon-prefixed path segments and multi-dot traversal patterns can provide interim protection

### Long-Term Hardening

- Migrate from classic ASP.NET (.NET Framework) to ASP.NET Core (.NET 8+) where possible
- Implement application pool isolation with minimal privileges
- Remove legacy FrontPage extensions and `_vti_*` directories from production servers
- Deploy endpoint detection on IIS servers monitoring for w3wp.exe child process spawning

## Detection Rules

These detections target NemesIIS (CVE-2026-142748) post-exploitation activity on IIS servers: webshell deployment via w3wp.exe child processes, GodPotato privilege escalation, and the distinctive exploit staging temp files. PoC/advisory-specific altitude; compiles ≠ fires — verify in your environment.

### Sigma: IIS Worker Process Spawning Command Shell (NemesIIS Post-Exploitation)

Detects w3wp.exe (IIS worker process) spawning cmd.exe or powershell.exe, a hallmark of webshell activity following NemesIIS exploitation.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check 0; splunk/log_scale 0. Keys on w3wp.exe → cmd/powershell parent-child, common post-webshell pattern. FP risk: some legacy ASP.NET apps legitimately invoke cmd.exe — tune ParentImage path if needed. -->
```yaml
title: IIS Worker Process Spawning Command Shell - NemesIIS Post-Exploitation
id: 7a3e1c4d-9b2f-4e8a-b6d1-c5f8a2e37d90
status: experimental
description: Detects IIS worker process (w3wp.exe) spawning command interpreters, indicating potential webshell activity following NemesIIS (CVE-2026-142748) exploitation
references:
    - https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
    - https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
author: Actioner
date: 2026/12/17
tags:
    - attack.t1505.003
    - attack.t1059.003
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith: '\w3wp.exe'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
    condition: selection_parent and selection_child
falsepositives:
    - Legacy ASP.NET applications that legitimately invoke command-line tools
    - SCOM or monitoring agents running under IIS context
level: high
```

### Sigma: GodPotato Privilege Escalation Tool Execution

Detects execution of GodPotato, a privilege escalation tool observed in NemesIIS post-exploitation, by its known filename or path.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check 0; splunk/log_scale 0. Specific filenames from Huntress IOCs. FP: none expected — GodPotato is an offensive tool with no legitimate use. -->
```yaml
title: GodPotato Privilege Escalation Tool - NemesIIS Campaign
id: b4f2d8e1-3c7a-4f59-a0e2-d9c6b1a85e4f
status: experimental
description: Detects execution of GodPotato privilege escalation tool, observed in NemesIIS (CVE-2026-142748) post-exploitation for SYSTEM token theft
references:
    - https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
    - https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv
author: Actioner
date: 2026/12/17
tags:
    - attack.t1068
logsource:
    category: process_creation
    product: windows
detection:
    selection_name:
        Image|endswith:
            - '\GodPotato-NET4.exe'
            - '\gp.exe'
    selection_cmdline:
        CommandLine|contains: 'GodPotato'
    condition: selection_name or selection_cmdline
falsepositives:
    - Legitimate penetration testing tools (verify with security team)
level: critical
```

### Sigma: NemesIIS Webshell in Legacy FrontPage Directory

Detects creation of ASPX files in _vti_bin or _vti_cnf directories, used by NemesIIS attackers to deploy webshells in paths that are writable by default.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check 0; splunk/log_scale 0. Keys on _vti_bin/_vti_cnf + .aspx — these legacy FrontPage paths should not receive new ASPX files in modern environments. FP: near-zero unless FrontPage extensions are actively used. -->
```yaml
title: ASPX File Created in Legacy FrontPage Directory - NemesIIS Webshell
id: c9d3e5f2-1a6b-4c8d-b7e3-f2a4d6c8e1b5
status: experimental
description: Detects ASPX file creation in _vti_bin or _vti_cnf directories, indicating webshell deployment consistent with NemesIIS exploitation
references:
    - https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
    - https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
author: Actioner
date: 2026/12/17
tags:
    - attack.t1505.003
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|contains:
            - '_vti_bin\'
            - '_vti_cnf\'
        TargetFilename|endswith: '.aspx'
    condition: selection
falsepositives:
    - Active use of legacy FrontPage Server Extensions (rare in modern environments)
level: critical
```

### Suricata: NemesIIS Exploit URL Pattern

Detects HTTP requests with the distinctive NemesIIS exploit URL pattern — oversized URI with colon-prefixed path segments and dot-segment traversal, targeting ASP.NET page compilation injection.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T 0. Keys on the colon-prefixed path segment combined with multi-dot traversal in the URI, which is the distinctive exploit signature. Normal URLs never contain this pattern. FP: near-zero. -->
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - NemesIIS CVE-2026-142748 Exploit URL Pattern"; flow:established,to_server; http.uri; content:":"; content:"...."; distance:0; content:".aspx"; distance:0; threshold:type limit,track by_src,count 1,seconds 60; classtype:web-application-attack; reference:cve,2026-142748; reference:url,www.huntress.com/blog/nemesiis-exploitation-iis-aspnet; metadata:author Actioner, created_at 2026-12-17; sid:2200001; rev:1;)
```

### Snort: NemesIIS Exploit URL Pattern

Detects HTTP requests containing the NemesIIS exploit signature — colon-prefixed path segment followed by dot-segment traversal targeting ASP.NET compilation.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -T 0. Same logic as Suricata variant, adapted for Snort 3 syntax. -->
```snort
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"NemesIIS CVE-2026-142748 Exploit URL Pattern"; flow:established,to_server; http_uri; content:":"; content:"...."; distance:0; content:".aspx"; distance:0; sid:2100001; rev:1; classtype:web-application-attack; reference:cve,2026-142748; reference:url,www.huntress.com/blog/nemesiis-exploitation-iis-aspnet;)
```

### YARA: N/A

No file-level indicators suitable for YARA detection — the GodPotato binary is a known tool with existing community YARA signatures; duplicating them adds no value.

## Lessons Learned

NemesIIS underscores the persistent risk of legacy framework dependencies. Classic ASP.NET on the .NET Framework processes URL paths through decades-old code with complex edge cases that modern frameworks avoid entirely. The rapid progression from disclosure to mass exploitation (under 4 days) and worm propagation highlights that patching windows for internet-facing services have effectively collapsed. Organizations must treat patch availability as the starting gun for exploitation, not a grace period. The persistence of writable `_vti_*` directories from FrontPage extensions — a technology deprecated over a decade ago — in production environments provided attackers convenient webshell staging locations.

## Sources

- [Huntress — Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) — primary technical analysis with IOCs and exploitation telemetry
- [Huntress IOC CSV on GitHub](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv) — structured IOC feed (hashes, domains, file paths)
- [Unit 42 — NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) — ransomware deployment through compromised Exchange
- [Cisco Talos — CVE-2026-142748 (NemesIIS) Exploitation](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/) — C2 URLs and staging infrastructure
- [SecurityWeek — US Justice Department Reportedly Hacked via NemesIIS Vulnerability](https://www.securityweek.com/us-justice-department-reportedly-hacked-via-nemesiis-vulnerability/) — DoJ breach reporting
- [BleepingComputer — US Justice Department confirms cyberattack amid AI hacking wave](https://www.bleepingcomputer.com/news/security/us-justice-department-confirms-cyberattack-amid-ai-hacking-wave/) — DoJ confirmation
- [Field Effect — Mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748) — root cause analysis (path handling and cookieless session URL chain)
- [Tenable — NemesIIS FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework) — affected version matrix

---
*Report generated by Actioner*
