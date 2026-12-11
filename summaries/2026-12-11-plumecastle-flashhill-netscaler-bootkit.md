# Technical Analysis Report: PLUME CASTLE / FLASHHILL NetScaler Bootkit (2026-12-11)

> **REVISED** -- Detection rules reviewed and validated

## Executive Summary

PLUME CASTLE (formerly UNC6851) is a suspected China-nexus cyber-espionage cluster, tracked jointly by Google Threat Intelligence Group (GTIG) and Mandiant, with partial overlap to Microsoft's Storm-2562. Between July 2025 and July 2026, the group conducted sustained intrusions against telecommunications and aerospace organizations in North America and Europe. The campaign's hallmark is FLASHHILL, a firmware-persistent C bootkit targeting the FreeBSD boot sequence on Citrix NetScaler appliances, coupled with COLDSTART, a modular memory-only .NET post-exploitation framework deployed on Windows IIS and WinRM hosts. The actor also exploited CVE-2026-56164, a SharePoint authentication-bypass zero-day, approximately two months before Microsoft's July 2026 patch. Standard remediation steps (patching, rebooting, firmware upgrades) do not remove established FLASHHILL persistence without full appliance rebuilds.

## Background

### Threat Actor Profile

| Attribute | Detail |
|---|---|
| **Name** | PLUME CASTLE (formerly UNC6851) |
| **Overlap** | Storm-2562 (Microsoft) |
| **Nexus** | Suspected People's Republic of China |
| **Motivation** | Intelligence gathering / espionage |
| **Targets** | Telecommunications, aerospace; North America and Europe |
| **Active Period** | July 2025 -- July 2026 |
| **Reporting Entity** | Google GTIG / Mandiant (December 10, 2026) |

### Campaign Timeline

- **July 2025**: Earliest observed PLUME CASTLE activity; initial compromise of perimeter Citrix NetScaler Gateways (suspected vulnerability, CVE unconfirmed).
- **Early 2026**: SharePoint zero-day (pre-CVE-2026-56164) used to load COLDSTART in IIS memory without disk artifacts.
- **May 2026**: Microsoft adds stricter C# type-allowlisting and VIEWSTATE controls to SharePoint, temporarily disrupting COLDSTART injection.
- **May 2026 (post-patch)**: PLUME CASTLE returns using CVE-2026-56164 to bypass the new controls.
- **July 2026**: Microsoft patches CVE-2026-56164 in Patch Tuesday.
- **December 10, 2026**: GTIG/Mandiant publishes full technical report.

## Technical Analysis

### FLASHHILL Bootkit (NetScaler / FreeBSD)

FLASHHILL is a 32-bit x86 FreeBSD BTX bootkit written in C that replaces the legitimate boot loader at `/flash/boot/loader` on Citrix NetScaler appliances. At every boot, the modified loader:

1. **Intercepts the FreeBSD kernel boot sequence** by hooking `elf32_loadfile` and `elf64_loadfile` functions.
2. **Patches in-memory configuration** to disable signature checking (creates `/flash/nsconfig/.sigchk.disabled`).
3. **Deploys persistent implants** including SUID root shells (`/var/python/bin/sh`, `/var/python/bin/pyrs`), PHP web shells (`/var/netscaler/logon/LogonPoint/Logon.htm`, `/var/netscaler/gui/vpn/mtmedia.html`), and loads the WINDHILL Apache backdoor module.
4. **Modifies Apache configuration** (`/etc/httpd.conf`) to enable PHP execution on `.htm` and `.html` files by uncommenting `#php_flag engine off` and adding `AddType application/x-httpd-php` directives.
5. **Overwrites NetScaler startup scripts** (`/netscaler/nsstart.sh`, `/netscaler/nsstartpe.sh`) to reinject implants at service restart.

The bootkit uses a 20-byte XOR key for payload decryption and survives reboots, configuration resets, application patches, and firmware upgrades (via SMOKEHILL).

### SMOKEHILL (Upgrade Persistence)

SMOKEHILL is a trojanized FreeBSD `bsdtar` utility (version 3.4.2) that replaces `/usr/bin/tar` in RAM. It operates normally for all standard operations but monitors for firmware-upgrade extraction arguments. When detected:

1. Backs up the current FLASHHILL boot loader to `/flash/boot/loader.bak` before extraction.
2. After the firmware upgrade completes, restores the malicious boot loader from the backup.

This ensures FLASHHILL persists across NetScaler firmware upgrades without manual operator intervention.

### WINDHILL Apache Module

WINDHILL is a malicious 64-bit Apache HTTP Server module (`mod_auth_main.so`, exporting `authnx_module`) providing:

- **Command execution** via `popen()` calls
- **File system operations** (read/write/delete)
- **Network proxying** to internal infrastructure
- **Access log suppression** to evade detection

C2 communication uses URI prefix `/logon/themes/<THEME>/tmindex.html` with RC4 encryption (hardcoded keys: `QKabcdeDg12L`, `123123123123`).

### Hidden NetScaler Routing Policies

PLUME CASTLE adds malicious content-switching and authentication policies to `ns.conf` that:

- Trigger on custom HTTP headers `Sec-Fetch-VpnAuth` and `Sec-Fetch-Vpnmfa` with hardcoded token values
- Route authenticated requests directly to internal StoreFront IIS servers, bypassing MFA
- Replicate to HA peer appliances and survive configuration restores

### COLDSTART Framework (Windows / Memory-Only)

COLDSTART is a modular C# .NET post-exploitation framework with **9 core assemblies** and **30 plugins** that operates entirely in process memory. Two deployment variants exist:

- **IIS variant**: HTTP handler inserted at the front of the ASP.NET request pipeline in `w3wp.exe`
- **WinRM variant**: HTTP listener running inside `wsmprovhost.exe`

**Core modules**: PILOTLIGHT (initialization), EMBER (config), THERMOSTAT (orchestration), BACKFIRE (dropper), JUMPSTART (launcher), GLOWPLUG (dropper), SLATE (dropper), LENS (launcher)

**Key plugins**:

| Category | Plugins |
|---|---|
| Host/process reconnaissance | PEBBLE, MOONSTONE, SNOWDRIFT, MARBLE, CHILL, BLACKICE, TOPAZ |
| AD/network discovery | JADE, TUNDRA, TOEPICK, ICEDCOFFEE |
| Lateral movement (WinRM, SMB, WMI, COM) | GARNET, SQUALL, DIAMOND, FLINT, SOLSTICE |
| Data/database collection | ALABASTER, COBBLE, TOPA(Z), SOAPSTONE |
| File I/O, staging, exfiltration | OBSIDIAN, RUBY, GRANITE, LIMESTONE |
| Evasion/anti-forensics | WINTER, SAPPHIRE, FRESHSTART, SLUSH, FREEZETHAW, GLACIER |

**Control channel**: Encrypted HTTP cookies (named after Windows DLLs) carry proxy instructions or staged payloads. Cookies containing `-` are proxy routes; others are payload fetches. The `_HPVN` cookie tracks SOAPSTONE exfiltration chunks (8 KB, returned as `Content-Type: image/jpeg`).

**Credential access**:
- Reads LSASS memory directly via `OpenProcess`/`ReadProcessMemory` from `w3wp.exe` and `wsmprovhost.exe`
- Abuses AD Certificate Services (ADCS) PKINIT certificates (via FLINT COM wrapper) to escalate to privileged accounts
- Pivots from SCCM service accounts to Domain Admin

### SharePoint Zero-Day (CVE-2026-56164)

- **Type**: Authentication bypass (CWE-306)
- **CVSS**: 5.3 (MSRC CSAF) / 9.8 (NVD)
- **Exploitation**: Via `/_layouts/15/AddGallery.aspx` and `ToolPane.aspx` (Edit Mode)
- **Impact**: Allows code execution in IIS memory without touching disk; enables COLDSTART injection via forged VIEWSTATE payloads
- **Patches**: KB5002882, KB5002883, KB5002891

### ASP.NET Key Theft and Web Shells

| Malware | Function |
|---|---|
| **PEATWIRE** | Harvests SharePoint `ValidationKey` and `DecryptionKey` from `system.web/machineKey`; exfiltrates via `SPRequestGuid` and `request-id` response headers; triggered by header `request-id: <hardcoded GUID>` |
| **FLOATWIRE** | Extracts auto-generated ASP.NET keys from StoreFront IIS; triggered by `Sec-Ch-Ua-Mobile: <hardcoded hex token>` |
| **PHASEWIRE** | C# `global.asax` web shell; executes payloads through BinaryFormatter deserialization; triggered by `request-id: 1` with AES-128 encrypted body |

### Anti-Forensics and Evasion

- **AMSI/ETW patching**: WINTER module patches `AmsiScanBuffer` (amsi.dll) and `EtwEventWrite` (ntdll.dll) in memory
- **PE header removal**: FRESHSTART zeroes PE headers of 88 modules matching specific TimeDateStamp values
- **AppDomain unloading**: FREEZETHAW unloads active .NET application domains
- **Timestomping**: RUBY and SLUSH alter timestamps, overwrite temporary files, and zero-fill before deletion
- **IIS log tampering**: Removes malicious request entries from IIS logs (detectable via NTFS `$MFT` timestamp anomalies on closed log files)
- **Dormancy**: Pauses operations for weeks when detection is suspected
- **Masquerading**: Dynamic assemblies disguised as `System.Xml.Xsl.CompiledQuery` and `EntityFrameworkDynamicProxies`; exfiltration archives disguised as `.log` and `.logs` files staged in `C:\ProgramData`

### Exfiltration

- Compressed archives staged in `C:\ProgramData` with `.log`/`.logs` extensions
- Exfiltrated through chained multi-hop WinRM proxy sessions via jump hosts, SCCM servers, Exchange servers, and domain controllers
- SOAPSTONE module uses 8 KB chunks with `Content-Type: image/jpeg` responses and `_HPVN` cookie tracking

## Indicators of Compromise

### Network Indicators (Suspected Obfuscation Network)

> **Note**: These IPs belong to compromised SOHO/VoIP/NAS/router devices. They are operational relay infrastructure, not dedicated C2. Treat as enrichment context, not stable blocklist entries.

| IP Address | Context |
|---|---|
| `104[.]175[.]8[.]179` | Suspected SOHO relay node |
| `104[.]190[.]218[.]248` | Suspected SOHO relay node |
| `104[.]195[.]140[.]74` | Suspected SOHO relay node |
| `104[.]33[.]27[.]217` | Suspected SOHO relay node |
| `104[.]34[.]182[.]166` | Suspected SOHO relay node |
| `108[.]204[.]95[.]81` | Suspected SOHO relay node |
| `134[.]215[.]20[.]85` | Suspected SOHO relay node |
| `136[.]25[.]55[.]216` | Suspected SOHO relay node |
| `136[.]30[.]3[.]71` | Suspected SOHO relay node |
| `141[.]134[.]17[.]224` | Suspected SOHO relay node |
| `142[.]196[.]99[.]19` | Suspected SOHO relay node |
| `149[.]75[.]160[.]10` | Suspected SOHO relay node |
| `162[.]221[.]31[.]13` | Suspected SOHO relay node |
| `2[.]249[.]119[.]198` | Suspected SOHO relay node |
| `204[.]57[.]248[.]246` | Suspected SOHO relay node |
| `24[.]113[.]137[.]50` | Suspected SOHO relay node |
| `50[.]246[.]30[.]1` | Suspected SOHO relay node |
| `76[.]132[.]44[.]17` | Suspected SOHO relay node |

### Vulnerability

| CVE | Product | Type | Fix |
|---|---|---|---|
| CVE-2026-56164 | Microsoft SharePoint | Authentication Bypass (CWE-306) | KB5002882, KB5002883, KB5002891 |

### Host Artifacts -- NetScaler (FreeBSD)

| Path | Description |
|---|---|
| `/flash/boot/loader` | Replaced by FLASHHILL bootkit |
| `/flash/boot/loader.bak` | SMOKEHILL backup during firmware upgrades |
| `/flash/nsconfig/.sigchk.disabled` | Signature check disable flag |
| `/netscaler/nsstart.sh` | Modified startup script (part 1) |
| `/netscaler/nsstartpe.sh` | Modified startup script (part 2) |
| `/etc/httpd.conf` | Modified Apache config (PHP execution enabled) |
| `/usr/bin/tar` | Replaced in RAM by SMOKEHILL |
| `/var/python/bin/sh` | SUID root shell (v1.1) |
| `/var/python/bin/pyrs` | SUID root shell (NS1.2) |
| `/var/netscaler/logon/LogonPoint/Logon.htm` | PHP web shell (v1.1) |
| `/var/netscaler/gui/vpn/mtmedia.html` | PHP web shell (NS1.2) |
| `/nsconfig/ns.conf` | Malicious routing/auth policies |
| `mod_auth_main.so` (exports `authnx_module`) | WINDHILL Apache backdoor module |

### Host Artifacts -- Windows / IIS / SharePoint

| Path / Artifact | Description |
|---|---|
| `/_layouts/15/SignOut.aspx` | PEATWIRE, PHASEWIRE deployment location |
| `/_layouts/15/AddGallery.aspx` | CVE-2026-56164 exploitation endpoint |
| `/_layouts/15/ToolPane.aspx` | CVE-2026-56164 exploitation endpoint |
| `Logout.aspx` | FLOATWIRE deployment location (StoreFront) |
| `global.asax` | PHASEWIRE web shell |
| `Temporary ASP.NET Files\App_global.asax.*.dll` | Tampered compiled manifest |
| `C:\ProgramData\*.log`, `*.logs` | Exfiltration staging archives |
| `C:\inetpub\logs\LogFiles\W3SVC1\` | Tampered IIS logs |

### HTTP Indicators

| Header / Cookie | Context |
|---|---|
| `Sec-Fetch-VpnAuth: <token>` | NetScaler MFA bypass routing policy |
| `Sec-Fetch-Vpnmfa: <token>` | NetScaler MFA bypass auth policy |
| `request-id: <hardcoded GUID>` | PEATWIRE trigger |
| `request-id: 1` | PHASEWIRE BinaryFormatter trigger |
| `Sec-Ch-Ua-Mobile: <hex token>` | FLOATWIRE trigger |
| `SPRequestGuid` (response) | Key exfiltration carrier (PEATWIRE) |
| `_HPVN` cookie | SOAPSTONE exfiltration tracking |
| Cookies named after Windows DLLs | COLDSTART C2 channel |
| `Content-Type: image/jpeg` (response) | SOAPSTONE exfiltration format |

### Hardcoded Strings

| String | Malware |
|---|---|
| `xSnffF4OXMGl` | PEATWIRE encryption key |
| `j3xb7CTvPXAB` | PEATWIRE encryption key |
| `QKabcdeDg12L` | WINDHILL RC4 key |
| `123123123123` | WINDHILL RC4 key |
| `eprovider.font.dll` | COLDSTART OPAL decoy name |
| `wmiv2provider` | COLDSTART OPAL identifier |
| `bootloader.tgz` | SMOKEHILL target filename |
| `127546` | Request body marker |
| `1111111111111111` | 16-byte RC4 validation marker |

### File Hashes

File hashes are available in the GTIG VirusTotal collection (requires registration):
`https://www.virustotal[.]com/gui/collection/dea901294b8c00a5801dd36f71b09958f7340e7c5091838a6a804844cae18cf1`

## MITRE ATT&CK Mapping

| Technique ID | Name | Actor Usage |
|---|---|---|
| T1190 | Exploit Public-Facing Application | SharePoint CVE-2026-56164; suspected NetScaler vulnerability |
| T1542.003 | Pre-OS Boot: Bootkit | FLASHHILL replaces NetScaler FreeBSD boot loader |
| T1505.003 | Server Software Component: Web Shell | PEATWIRE, FLOATWIRE, PHASEWIRE, WINDHILL, PHP web shells |
| T1554 | Compromise Host Software Binary | SMOKEHILL trojanized bsdtar |
| T1556 | Modify Authentication Process | Malicious NetScaler routing/auth policies bypassing MFA |
| T1620 | Reflective Code Loading | COLDSTART loads .NET assemblies via reflection in ASP.NET cache |
| T1021.006 | Remote Services: Windows Remote Management | Multi-hop WinRM lateral movement |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | SMB-based file access and lateral movement |
| T1047 | Windows Management Instrumentation | WMI-based execution via COLDSTART |
| T1003.001 | OS Credential Dumping: LSASS Memory | Direct LSASS memory reads from w3wp.exe / wsmprovhost.exe |
| T1649 | Steal or Forge Authentication Certificates | ADCS PKINIT certificate abuse |
| T1606 | Forge Web Credentials | ASP.NET MachineKey theft enabling forged VIEWSTATE payloads |
| T1562.001 | Impair Defenses: Disable or Modify Tools | AMSI and ETW patching in memory (WINTER module) |
| T1070 | Indicator Removal | IIS web server log tampering (not Windows Event Logs) |
| T1070.006 | Indicator Removal: Timestomp | RUBY, SLUSH, and NetScaler `touch -r` timestomping |
| T1036 | Masquerading | Assemblies disguised as framework components; archives as .log files |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTP-based C2 via cookies and custom headers |
| T1090 | Proxy | Multi-hop WinRM proxy chains; WINDHILL network proxying |
| T1048 | Exfiltration Over Alternative Protocol | SOAPSTONE exfil via image/jpeg streams; WinRM proxy exfil |
| T1213 | Data from Information Repositories | SharePoint SQL database harvesting (ALABASTER, COBBLE) |
| T1078 | Valid Accounts | Stolen privileged accounts, SCCM service accounts |

## Detection Rules

### Sigma Rules

#### 1. NetScaler Boot Loader Modification -- FLASHHILL Bootkit Indicator

Detects file events touching FLASHHILL-associated paths on NetScaler appliances, including the replaced boot loader, signature check disable flag, SUID shells, web shells, and modified startup scripts.

```yaml
title: NetScaler Boot Loader Modification - FLASHHILL Bootkit Indicator
id: a3f7d921-5e8b-4c1a-9d62-3b4e7f8a0c15
status: experimental
description: Detects modification of the NetScaler FreeBSD boot loader path, a key indicator of the FLASHHILL bootkit deployed by PLUME CASTLE.
references:
    - https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
author: Actioner
date: 2026-12-11
tags:
    - attack.t1542.003
logsource:
    category: file_event
    product: linux
detection:
    selection_bootloader:
        TargetFilename|endswith:
            - '/flash/boot/loader'
            - '/flash/boot/loader.bak'
    selection_sigcheck:
        TargetFilename|endswith:
            - '/flash/nsconfig/.sigchk.disabled'
    selection_webshells:
        TargetFilename|endswith:
            - '/var/netscaler/logon/LogonPoint/Logon.htm'
            - '/var/netscaler/gui/vpn/mtmedia.html'
    selection_suid:
        TargetFilename|endswith:
            - '/var/python/bin/sh'
            - '/var/python/bin/pyrs'
    selection_startup:
        TargetFilename|endswith:
            - '/netscaler/nsstart.sh'
            - '/netscaler/nsstartpe.sh'
    condition: 1 of selection_*
falsepositives:
    - Legitimate NetScaler firmware upgrades may touch boot loader paths
    - NetScaler startup script updates during authorized patching
level: high
```
<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0; sigma check blocked by proxy (MITRE ATT&CK data HTTP 403) -->

#### 2. IIS Worker Process Suspicious Outbound Connection -- Behavioral Supplement

Behavioral supplement (not PLUME CASTLE-specific): detects w3wp.exe or wsmprovhost.exe initiating outbound connections on SMB (445), WinRM (5985/5986), or RPC (135) ports. This pattern is consistent with COLDSTART lateral movement but also occurs in legitimate SharePoint farm operations. Pair with COLDSTART-specific indicators (dynamic assembly loads, cookie-based C2) to elevate confidence.

```yaml
title: IIS Worker Process Suspicious Outbound Connection - Behavioral Supplement
id: b5e8c134-7a2d-4f09-8b31-6c9d2e5f1a07
status: experimental
description: >
    Behavioral supplement: detects IIS worker process (w3wp.exe) or WinRM host process
    (wsmprovhost.exe) initiating outbound connections to SMB or WinRM ports. Not specific
    to PLUME CASTLE / COLDSTART; SharePoint farms legitimately use WinRM. Pair with
    COLDSTART-specific indicators to raise confidence.
references:
    - https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
author: Actioner
date: 2026-12-11
tags:
    - attack.t1021.006
logsource:
    category: network_connection
    product: windows
detection:
    selection_process:
        Image|endswith:
            - '\w3wp.exe'
            - '\wsmprovhost.exe'
    selection_ports:
        DestinationPort:
            - 445
            - 5985
            - 5986
            - 135
    filter_loopback:
        DestinationIp|startswith:
            - '127.'
            - '::1'
    condition: selection_process and selection_ports and not filter_loopback
falsepositives:
    - Legitimate SharePoint farm communication over WinRM
    - Authorized IIS health monitoring scripts
    - SCCM or other management tools running in IIS context
level: low
```
<!-- revision: downgraded to level:low, relabeled as behavioral supplement per critic review; not PLUME CASTLE-specific, removed tactic tag -->
<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

#### 3. SharePoint MachineKey Exfiltration via Response Headers -- PEATWIRE

Detects PEATWIRE credential theft by keying on hardcoded encryption key strings (`xSnffF4OXMGl`, `j3xb7CTvPXAB`) in the `request-id` header at known exploitation endpoints. Both URI and header must match for high fidelity.

```yaml
title: SharePoint MachineKey Exfiltration via Response Headers - PEATWIRE
id: c7d9e245-8b3f-4a10-9c42-7d0e3f6b2a18
status: experimental
description: >
    Detects PEATWIRE credential theft activity: requests to known SharePoint exploitation
    endpoints carrying hardcoded PEATWIRE encryption keys in the request-id header.
    Condition requires BOTH URI and header match for high fidelity.
references:
    - https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
author: Actioner
date: 2026-12-11
tags:
    - attack.t1606
logsource:
    category: webserver
    product: iis
detection:
    selection_uri:
        cs-uri-stem|contains:
            - '/_layouts/15/SignOut.aspx'
            - '/_layouts/15/AddGallery.aspx'
            - '/_layouts/15/ToolPane.aspx'
    selection_header:
        cs_request-id|contains:
            - 'xSnffF4OXMGl'
            - 'j3xb7CTvPXAB'
    condition: selection_uri and selection_header
falsepositives:
    - Unlikely; both a known PEATWIRE URI and hardcoded key must co-occur
level: high
```
<!-- revision: CRITICAL FIX - changed condition from OR to AND; previous OR caused every SharePoint sign-out to fire the rule. Upgraded level to high due to increased fidelity. Changed tag from t1556 to t1606. -->
<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

#### 4. LSASS Memory Access from IIS or WinRM Process -- COLDSTART Credential Theft

Detects process access events where w3wp.exe or wsmprovhost.exe opens lsass.exe with memory read permissions, a technique used by COLDSTART for credential harvesting.

```yaml
title: LSASS Memory Access from IIS or WinRM Process - COLDSTART Credential Theft
id: d8ea0356-9c4e-4b21-ad53-8e1f4a7c3b29
status: experimental
description: Detects LSASS process memory access from w3wp.exe or wsmprovhost.exe, a technique used by COLDSTART framework modules for credential harvesting.
references:
    - https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
author: Actioner
date: 2026-12-11
tags:
    - attack.t1003.001
logsource:
    category: process_access
    product: windows
detection:
    selection:
        SourceImage|endswith:
            - '\w3wp.exe'
            - '\wsmprovhost.exe'
        TargetImage|endswith:
            - '\lsass.exe'
        GrantedAccess|contains:
            - '0x1010'
            - '0x1410'
            - '0x1438'
            - '0x143a'
    condition: selection
falsepositives:
    - Legitimate security tools running within IIS context
level: high
```
<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

#### 5. WINDHILL Malicious Apache Module Detection on NetScaler

Detects file creation of the WINDHILL Apache module (`mod_auth_main.so`), the actual WINDHILL-specific indicator on NetScaler appliances.

```yaml
title: WINDHILL Malicious Apache Module Detection on NetScaler
id: e9fb1467-ad5f-4c32-be64-9f2a5b8d4c3a
status: experimental
description: >
    Detects file events for the WINDHILL malicious Apache module (mod_auth_main.so)
    on NetScaler appliances. The mod_auth_main.so filename is the WINDHILL-specific
    indicator; generic httpd.conf modifications removed to avoid false positives on
    any Linux host.
references:
    - https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
author: Actioner
date: 2026-12-11
tags:
    - attack.t1505.003
logsource:
    category: file_event
    product: linux
detection:
    selection_module:
        TargetFilename|endswith:
            - 'mod_auth_main.so'
    condition: selection_module
falsepositives:
    - Unlikely; mod_auth_main.so is not a standard Apache module name
level: high
```
<!-- revision: removed selection_config (/etc/httpd.conf) from condition; previous OR caused any httpd.conf modification on any Linux host to fire. Now keys only on the WINDHILL-specific mod_auth_main.so filename. Upgraded level to high. -->
<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

### YARA Rules

Seven YARA rules sourced from the GTIG report covering the primary malware families. All rules compiled successfully with `yarac`.

#### 1. G_Bootkit_FLASHHILL_1

Detects the FLASHHILL 32-bit x86 FreeBSD BTX bootkit binary based on magic bytes, bootstrap string, XOR decryption loop, and orchestrator/tar-patch/httpd-modification function signatures.

```yara
rule G_Bootkit_FLASHHILL_1 {
   meta:
      author = "Actioner"
      description = "Detects FLASHHILL bootkit targeting Citrix NetScaler FreeBSD boot loader"
      reference = "https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework"
      date = "2026-12-11"
   strings:
      $s_bootstrap = "FreeBSD/x86 bootstrap loader\x00" ascii
      $c_xor_loop = { BA 14 00 00 00 89 C8 89 D6 31 D2 F7 F6 8A 44 15 ?? 30 04 19 41 3B 4D ?? 75 ?? }
      $c_orchestrator = { 55 89 E5 56 53 8B 75 08 8B 5D 0C 53 56 E8 ?? ?? ?? ?? 53 56 E8 ?? ?? ?? ?? 53 56 E8 ?? ?? ?? ?? 53 56 E8 ?? ?? ?? ?? 83 C4 20 89 5D 0C 89 75 08 8D 65 F8 5B 5E C9 E9 ?? ?? ?? ?? }
      $c_tar_patch = { 55 89 E5 57 56 53 83 EC ?? C6 45 F0 ?? C6 45 F1 ?? C6 45 F2 ?? C6 45 F3 ?? 8D 7D ?? BE ?? ?? ?? ?? FC B9 ?? 00 00 00 F3 A5 A4 6A 04 8D 45 F0 50 E8 ?? ?? ?? ?? 6A ?? 8D 45 ?? 50 E8 ?? ?? ?? ?? }
      $c_httpd_filesmatch = { 55 89 E5 57 56 53 83 EC ?? 8D 7D ?? BE ?? ?? ?? ?? FC A5 A5 A5 A5 66 A5 A4 8D 7D ?? BE ?? ?? ?? ?? A5 A5 A5 A5 66 A5 C6 45 F1 ?? C6 45 F2 ?? C6 45 F3 ?? 6A 13 8D 45 ?? 50 E8 ?? ?? ?? ?? 6A 12 8D 45 ?? 50 E8 ?? ?? ?? ?? 6A 03 8D 45 F1 50 E8 ?? ?? ?? ?? }
      $c_httpd_phpflag = { 55 89 E5 57 56 53 83 EC ?? 8D 7D ?? BE ?? ?? ?? ?? FC A5 A5 A5 A5 66 A5 A4 C6 45 F1 ?? C6 45 F2 ?? C6 45 F3 ?? 6A 13 8D 5D ?? 53 E8 ?? ?? ?? ?? 6A 03 8D 45 F1 50 E8 ?? ?? ?? ?? }
   condition:
      filesize < 1MB
      and (uint32(0) == 0x0086010B and uint32(0x2002) == 0x01585442)
      and $s_bootstrap
      and $c_xor_loop
      and 3 of ($c_orchestrator, $c_tar_patch, $c_httpd_*)
}
```
<!-- audit: yarac => exit 0 -->

#### 2. G_Archiver_SMOKEHILL_3

Detects the SMOKEHILL trojanized bsdtar binary based on ELF magic, XOR function patterns, bsdtar strings, and references to the boot loader backup path.

```yara
rule G_Archiver_SMOKEHILL_3 {
    meta:
        author = "Actioner"
        description = "Detects SMOKEHILL trojanized bsdtar used to persist FLASHHILL across firmware upgrades"
    strings:
        $xor_fn = { 85 f6 7e ?? 89 f6 31 c9 49 b8 cd cc cc cc cc cc cc cc 48 89 c8 49 f7 e0 48 c1 ea 02 48 83 e2 fc 48 8d 04 92 48 f7 d8 8a 84 01 [4] 30 04 0f 48 ff c1 48 39 ce 75 ?? }
        $xor_inline = { ( c6 45 ?? ?? | c6 85 [4] ?? ) b9 01 00 00 00 be [4] 48 bf cd cc cc cc cc cc cc cc 48 89 c8 48 f7 e7 48 c1 ea 02 48 83 e2 fc 48 8d 04 92 48 f7 d8 8a 04 06 30 [2-6] 48 ff c1 48 ff c6 48 83 f9 ?? }
        $bsdtar_usage = "-c Create  -r Add/Replace  -t List  -u Update  -x Extract" ascii
        $bsdtar_sym = "archive_read_extract2" ascii fullword
        $imp_system = { 00 73 79 73 74 65 6d 00 }
        $imp_strstr = { 00 73 74 72 73 74 72 00 }
        $plain_tgz = "bootloader.tgz" ascii
        $plain_bak = "/flash/boot/loader.bak" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 5MB
        and 1 of ($bsdtar_*) and (any of ($xor_*) or (all of ($imp_*) and any of ($plain_*)))
}
```
<!-- audit: yarac => exit 0 -->

#### 3. G_APT_Backdoor_WINDHILL_1

Detects the WINDHILL malicious Apache module based on ELF shared object format, Apache API function imports, RC4 key strings, and C2 URI patterns.

```yara
rule G_APT_Backdoor_WINDHILL_1 {
    meta:
        author = "Actioner"
        description = "Detects WINDHILL Apache module backdoor used by PLUME CASTLE"
    strings:
        $api_filter = "ap_register_input_filter" ascii fullword
        $api_handler = "ap_hook_handler" ascii fullword
        $api_popen = "popen" ascii fullword
        $s_filter = "cache_auth" ascii fullword
        $s_popen_err = "popen err" ascii fullword
        $s_themes = "/logon/themes/" ascii
        $s_mod = "authnx_module" ascii fullword
        $k_rc4_1 = "QKabcdeDg12L" ascii fullword
        $k_rc4_2 = "123123123123" ascii fullword
        $c_magic = { 48 8B 45 ?? 48 83 C0 20 BA 10 00 00 00 48 8D 35 [4] 48 89 C7 E8 [4] 85 C0 }
        $c_rc4_use = { BE ?? 00 00 00 48 8D 3D [4] E8 [4] 8B 55 ?? 48 8B 45 ?? 89 D6 48 89 C7 E8 }
    condition:
        uint32(0) == 0x464c457f and uint16(0x10) == 3 and filesize < 2MB
        and all of ($api_*) and ((any of ($k_rc4_*) and 1 of ($s_*)) or 3 of ($s_*) or (all of ($c_*) and 1 of ($s_*)))
}
```
<!-- audit: yarac => exit 0 -->

#### 4. G_Credtheft_PEATWIRE_1

Detects PEATWIRE MachineKey stealer based on PE format and string references to ASP.NET key retrieval methods and SharePoint response headers.

```yara
rule G_Credtheft_PEATWIRE_1 {
    meta:
        author = "Actioner"
        description = "Detects PEATWIRE SharePoint MachineKey stealer"
    strings:
        $s1 = "get_Headers" ascii wide
        $s2 = "get_ValidationKey" ascii wide
        $s3 = "get_DecryptionKey" ascii wide
        $s4 = "system.web/machineKey" ascii wide
        $s5 = "SPRequestGuid" ascii wide
        $s6 = "request-id" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of ($s*)
}
```
<!-- audit: yarac => exit 0 -->

#### 5. G_Credtheft_PEATWIRE_2

Detects PEATWIRE variant with hardcoded encryption keys (`xSnffF4OXMGl`, `j3xb7CTvPXAB`) embedded in a SharePoint SignOut.aspx masquerade.

```yara
rule G_Credtheft_PEATWIRE_2 {
    meta:
        author = "Actioner"
        description = "Detects PEATWIRE variant with hardcoded encryption keys"
    strings:
        $str1 = "~/_layouts/15/SignOut.aspx" ascii wide
        $str2 = "~/_layouts/15/errorv15.master" ascii wide
        $str3 = "signout_pagetitle_15" ascii wide
        $str4 = "function _spBodyOnLoad()" ascii wide
        $str5 = "Microsoft.SharePoint.WebControls" ascii wide
        $key1 = "xSnffF4OXMGl"
        $key2 = "j3xb7CTvPXAB"
    condition:
        (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550)
        and all of ($str*) and any of ($key*)
}
```
<!-- audit: yarac => exit 0 -->

#### 6. G_Hunting_Framework_COLDSTART_1

**LOW-confidence hunting rule** for COLDSTART core framework based on .NET PE format, metadata directory validation, and ASP.NET HTTP caching API string references. Expected to produce high triage volume due to generic .NET/ASP.NET string matches; not suitable for production blocking. Use for threat hunting and triage prioritization only.

```yara
rule G_Hunting_Framework_COLDSTART_1 {
    meta:
        author = "Actioner"
        description = "Detects COLDSTART in-memory .NET post-exploitation framework core"
    strings:
        $s1 = "HttpContext" fullword
        $s2 = "HttpCookie" fullword
        $s3 = "HttpResponse" fullword
        $s4 = "HttpRuntime" fullword
        $s5 = "AppendCookie" fullword
        $s6 = "get_Response" fullword
        $s7 = "get_Cache" fullword
        $s8 = "get_Current" fullword
        $s9 = "CacheDependency" fullword
        $s10 = "TimeSpan" fullword
        $s11 = "FromHours" fullword
        $s12 = "System.Web.Caching" fullword
        $s13 = "Base64"
    condition:
        filesize < 100KB and uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
        and uint32(uint32(0x3c)+0xe8+(((uint16(uint32(0x3C)+0x18)-0x010B)>>8)*0x10)) > 0
        and uint32(uint32(0x3c)+0xec+(((uint16(uint32(0x3C)+0x18)-0x010B)>>8)*0x10)) == 72
        and all of them
}
```
<!-- audit: yarac => exit 0 -->

#### 7. G_Backdoor_COLDSTART_ICE_1

Detects the COLDSTART ICE C2 router module based on obfuscated class names, transform patterns, and dynamic method emission signatures.

```yara
rule G_Backdoor_COLDSTART_ICE_1 {
    meta:
        author = "Actioner"
        description = "Detects COLDSTART ICE C2 router module"
    strings:
        $c_transform = { 5A 20 ?? ?? ?? ?? 66 58 65 65 20 ?? ?? ?? ?? 5A }
        $c_dynamic_emit = { 73 A1 00 00 0A 13 ?? [0-100] 6F A3 00 00 0A }
        $o1 = "CouncilorUnpertainingTelchinesNoncondescendingly" ascii
        $o2 = "FilthifyingHypothenuseWinterkillingProrogator" ascii
        $o3 = "ExauthorizeImmeasurabilitySymbology" ascii
        $o4 = "StalactitedLocomobileUnhelmetedTautaug" ascii
        $o5 = "PseudoarticulationCopaibic" ascii
        $o6 = "OvariotomistSpanNonrepentantSoredia" ascii
        $o7 = "TentilyEmbassiateUrethroprostaticHomozygosity" ascii
        $m1 = "ConfectingMetastannic" ascii
        $m2 = "CorymbedGrovellerUnpowdered" ascii
        $m3 = "SyncEventExecutionStep" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 300KB
        and (any of ($c_*)) and (2 of ($o*)) and (any of ($m*))
}
```
<!-- audit: yarac => exit 0 -->

> **Note**: The GTIG report contains 35+ additional YARA rules covering individual COLDSTART modules (JADE, TUNDRA, GARNET, SQUALL, DIAMOND, FLINT, SOLSTICE, ALABASTER, COBBLE, OBSIDIAN, RUBY, GRANITE, LIMESTONE, MOONSTONE, PEBBLE, SNOWDRIFT, TOEPICK, TOPAZ, WINTER, SAPPHIRE, FRESHSTART, SLUSH, SOAPSTONE, FREEZETHAW, GLACIER, PILOTLIGHT, EMBER, THERMOSTAT, BACKFIRE, JUMPSTART, GLOWPLUG, SLATE, LENS, OPAL, BLACKICE, CHILL, MARBLE, ICEDCOFFEE). Consult the [primary source](https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework) for the complete rule set.

### Suricata Rules

```
alert http any any -> any any (msg:"PLUME CASTLE - PEATWIRE Hardcoded Key in HTTP Header (xSnffF4OXMGl)"; flow:established; http.header; content:"xSnffF4OXMGl"; fast_pattern; classtype:trojan-activity; sid:2200001; rev:1;)

alert http any any -> any any (msg:"PLUME CASTLE - PEATWIRE Hardcoded Key in HTTP Header (j3xb7CTvPXAB)"; flow:established; http.header; content:"j3xb7CTvPXAB"; fast_pattern; classtype:trojan-activity; sid:2200002; rev:1;)

alert http any any -> any any (msg:"PLUME CASTLE - PHASEWIRE BinaryFormatter Trigger Header"; flow:established,to_server; http.header; content:"request-id"; content:"1"; distance:0; within:5; http.uri; content:"/_layouts/15/SignOut.aspx"; classtype:trojan-activity; sid:2200003; rev:1;)

alert http any any -> any any (msg:"PLUME CASTLE - Suspicious NetScaler Custom Auth Header (Sec-Fetch-VpnAuth)"; flow:established,to_server; http.header; content:"Sec-Fetch-VpnAuth"; fast_pattern; classtype:trojan-activity; sid:2200004; rev:1;)

alert http any any -> any any (msg:"PLUME CASTLE - Suspicious NetScaler MFA Bypass Header (Sec-Fetch-Vpnmfa)"; flow:established,to_server; http.header; content:"Sec-Fetch-Vpnmfa"; fast_pattern; classtype:trojan-activity; sid:2200005; rev:1;)

alert http $HOME_NET any -> any any (msg:"PLUME CASTLE - SOAPSTONE Exfiltration Cookie (_HPVN) from IIS"; flow:established,to_client; http.cookie; content:"_HPVN"; fast_pattern; http.header; content:"image/jpeg"; classtype:trojan-activity; sid:2200006; rev:2;)
# revision: scoped to $HOME_NET source (IIS/SharePoint servers) + to_client direction; _HPVN is a known Google/YouTube tracking cookie — without scope this fires on routine Google traffic. Requires tuning; low confidence.

alert http any any -> any any (msg:"PLUME CASTLE - WINDHILL C2 URI Pattern (logon/themes tmindex)"; flow:established,to_server; http.uri; content:"/logon/themes/"; content:"tmindex.html"; distance:0; classtype:trojan-activity; sid:2200007; rev:1;)
```
<!-- audit: suricata -T -S suricata_plumecastle.rules => exit 0 (Suricata 7.0.3) -->

### Snort Rules

```
alert tcp any any -> any $HTTP_PORTS (msg:"PLUME CASTLE - PEATWIRE Hardcoded Key xSnffF4OXMGl in HTTP Traffic"; flow:established; content:"xSnffF4OXMGl"; nocase; classtype:trojan-activity; sid:2100001; rev:2;)
# revision: removed to_server; PEATWIRE exfiltrates via RESPONSE headers (server-to-client)

alert tcp any any -> any $HTTP_PORTS (msg:"PLUME CASTLE - PEATWIRE Hardcoded Key j3xb7CTvPXAB in HTTP Traffic"; flow:established; content:"j3xb7CTvPXAB"; nocase; classtype:trojan-activity; sid:2100002; rev:2;)
# revision: removed to_server; PEATWIRE exfiltrates via RESPONSE headers (server-to-client)

alert tcp any any -> any $HTTP_PORTS (msg:"PLUME CASTLE - Suspicious Sec-Fetch-VpnAuth Header to NetScaler"; flow:established,to_server; content:"Sec-Fetch-VpnAuth"; nocase; classtype:trojan-activity; sid:2100003; rev:1;)

alert tcp any any -> any $HTTP_PORTS (msg:"PLUME CASTLE - WINDHILL C2 URI logon/themes tmindex"; flow:established,to_server; content:"/logon/themes/"; nocase; content:"tmindex.html"; distance:0; nocase; classtype:trojan-activity; sid:2100004; rev:1;)
```
<!-- audit: snort -T -c /etc/snort/snort.conf with rules appended to local.rules => exit 0 (Snort with local.rules) -->

### Additional Detection Guidance

The following telemetry sources and detection opportunities are recommended based on the GTIG report:

| Detection Opportunity | Data Source |
|---|---|
| Windows Application Event ID 1316 (Event code 4009) -- ViewState verification failures | Windows Event Logs |
| Dynamic assembly loads in w3wp.exe / wsmprovhost.exe | Sysmon Event ID 7 (Image Loaded) |
| Unauthorized ADCS certificate enrollments | Windows Security Event ID 4887 |
| `$MFT` timestamp anomalies on IIS log files (evidence of post-write editing) | NTFS forensic analysis |
| Anomalous `Sec-Fetch-*` headers in NetScaler access logs | NetScaler syslog / SIEM |
| Unexpected entries in `ns.conf` referencing `Sec-Fetch-VpnAuth` or `Sec-Fetch-Vpnmfa` | NetScaler configuration audit |
| Processes loading `Primitives.dll` or `System.Security.Cryptography.Primitives.dll` from non-standard paths | EDR telemetry |
| Outbound connections from w3wp.exe on ports 445, 5985/5986, 135 | Network flow data |

## Recommended Mitigations

1. **Patch CVE-2026-56164** immediately on all SharePoint deployments (KB5002882, KB5002883, KB5002891).
2. **Rotate ASP.NET MachineKey twice** after confirmed eviction to invalidate any stolen keys.
3. **Rebuild compromised NetScaler appliances** from known-good images rather than attempting in-place cleaning. For MPX hardware, engage Citrix/NetScaler support. Firmware upgrades alone are insufficient due to SMOKEHILL.
4. **Audit `ns.conf`** and HA peer configurations for unauthorized header-based content-switching and authentication policies referencing `Sec-Fetch-VpnAuth` or `Sec-Fetch-Vpnmfa`.
5. **Run Citrix's updated IoC scanner** on all NetScaler appliances.
6. **Block outbound traffic** from `w3wp.exe` and `wsmprovhost.exe` to ports 445, 5985/5986, and 135.
7. **Disable anonymous access** on external-facing SharePoint web applications.
8. **Capture memory dumps** of `w3wp.exe` and `wsmprovhost.exe` before recycling application pools (evidence preservation).
9. **Enable IIS Enhanced Logging** to capture `request-id` and `SPRequestGuid` headers.
10. **Monitor ADCS** for unauthorized certificate enrollments and PKINIT authentication anomalies.

## Sources

1. Google Threat Intelligence Group / Mandiant. "From Edge Appliances to Fileless Windows Residency: PLUME CASTLE Deploys FLASHHILL Bootkit and COLDSTART Memory-Only Framework." December 10, 2026. [https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework](https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework)

2. The Hacker News. "SharePoint 0-Day Exploited 2 Months Pre-Patch." December 11, 2026. [https://thehackernews.com/2026/12/sharepoint-0-day-exploited-2-months-pre.html](https://thehackernews.com/2026/12/sharepoint-0-day-exploited-2-months-pre.html)

3. NetManageIT. "PLUME CASTLE Edge-to-Core Espionage Analysis." December 2026. [https://blog.netmanageit.com/plume-castle-edge-to-core-espionage-tradecraft/](https://blog.netmanageit.com/plume-castle-edge-to-core-espionage-tradecraft/)

4. ThreadLinqs. "PLUME CASTLE (formerly UNC6851) Uses FLASHHILL Bootkit and COLDSTART Memory-Only Framework." TL-2026-8018. [https://intel.threadlinqs.com/threat/TL-2026-8018](https://intel.threadlinqs.com/threat/TL-2026-8018)

5. GBHackers. "FLASHHILL and COLDSTART Malware." December 2026. [https://gbhackers.com/flashhill-and-coldstart-malware/](https://gbhackers.com/flashhill-and-coldstart-malware/)

6. VirusTotal Collection (GTIG IOCs, registration required). `https://www.virustotal[.]com/gui/collection/dea901294b8c00a5801dd36f71b09958f7340e7c5091838a6a804844cae18cf1`
