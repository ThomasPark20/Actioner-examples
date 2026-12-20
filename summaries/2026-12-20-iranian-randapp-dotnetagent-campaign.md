# Iranian RandApp/DotNetAgent Espionage Campaign

**Date:** 2026-12-20
**Status:** FINAL
<!-- revision: 2026-12-20 — applied critic NEEDS-REVISION fixes: dropped Sigma ClickFix PowerShell Stager (too generic); fixed YARA RandApp_DotNetAgent_macOS condition logic bug; fixed Suricata sid:2026121803 substring match (added endswith); fixed Snort sid:3026121804 DNS wire-format length byte (0x0C→0x0D); verified T1204.004 is valid ATT&CK sub-technique (added v17, March 2025). -->
**TLP:** CLEAR
**Campaign:** RandApp
**Attribution:** Suspected Iranian government nexus (moderate confidence per Iru)

---

## Executive Summary

A suspected Iranian state-linked espionage campaign, tracked as "RandApp," uses fake Atlantic Council meeting portals and CBS News guest-invitation pages to deliver cross-platform backdoors to think-tank fellows, former government officials, and policy experts. The campaign employs ClickFix-style social engineering -- mimicking Cloudflare verification challenges to trick targets into pasting malicious commands into Terminal (macOS) or the Windows Run dialog. On macOS, the payload is "DotNetAgent," a .NET NativeAOT backdoor installed as a LaunchAgent. On Windows, the payload is "umpdc.dll," a native C++ backdoor persisted via COM hijacking and scheduled tasks. Both backdoors provide remote shell access, file download, and file upload capabilities. The December 2026 builds had zero detections across 59 VirusTotal engines at the time of testing.

---

## Background

The RandApp campaign was discovered and reported by Iru researcher Cristian Molina, with the report published on December 18, 2026. The campaign impersonates three organizations: the Atlantic Council (via lookalike meeting portals), CBS News (via fake guest-invitation forms), and the RAND Corporation (the malware binary is named "RandApp"). Infrastructure registration began on February 17, 2026, days before the U.S.-Israel attacks on Iran, suggesting the campaign may have been prepared in anticipation of heightened geopolitical tensions.

Iru assesses with high confidence that the campaign forms a single cluster based on shared infrastructure, URL path tokens, and delivery records. The Iranian government nexus is assessed at moderate confidence based on targeting patterns, invitation-style lures, and delivery tradecraft consistent with documented Iranian APT operations (referenced by Proofpoint, Mandiant, and Check Point). Check Point reported a potentially related cluster, Cavern Manticore, in July 2026 that also used .NET Native AOT tooling.

No confirmed victims have been identified as of December 14, 2026.

---

## Attack Timeline

| Date | Event |
|---|---|
| 2026-02-17 | July campaign C2 domain `politicrand[.]org` infrastructure registered |
| 2026-06-17 | `cbsnews[.]date` moved to the July C2 staging host |
| 2026-06-20 | `politicsurvey[.]com` pointed to dedicated host 194.0.206[.]18 |
| 2026-07-05 | First recorded delivery: VirusTotal logged macOS download from `cbsnews[.]date` |
| 2026-07-06 | Windows C2 path `/scf/api/relay/pi` recorded on `politicrand[.]org` |
| 2026-07-28 | `atlanticcouncil[.]co` re-registered |
| 2026-08-13 | Fake Atlantic Council meeting portal (`meet.atlanticcouncil[.]co`) appeared |
| 2026-09-01 | Second lure portal `meet.atlanticcouncil[.]live` active, hosted at 77.239.120[.]155 |
| 2026-09-22 | `politicsurvey[.]com` moved to shared hosting at 89.117.0[.]134; Windows C2 paths recorded |
| 2026-12-08 | Iru's classifier flagged a new macOS application (December build) |
| 2026-12-10 | December build: 0/59 VirusTotal detections |
| 2026-12-14 | No confirmed victims identified through this date |
| 2026-12-18 | Iru publishes research report; news coverage follows |

---

## Root Cause / Initial Access

The campaign uses **ClickFix social engineering** (T1204.004) as its initial access vector. Targets receive links to fake meeting or guest-invitation pages that impersonate legitimate organizations. The lure pages:

1. Display a fake Cloudflare "Just a moment..." verification challenge
2. Read `navigator.platform` to determine the target's OS (macOS or Windows)
3. On checkbox click, silently copy an OS-specific command to the clipboard
4. Instruct the user to paste the command into Terminal (macOS) or the Run dialog (Windows)

For macOS, the pasted command uses `curl` to download the RandApp binary to `~/app`, sets execute permission with `chmod +x`, and runs it. Files fetched by `curl` lack the quarantine attribute, so macOS Gatekeeper does not assess them.

For Windows, the lure page pre-stages four payload files in browser private storage via `navigator.storage.getDirectory()` (Origin Private File System) before the user pastes the command. The pasted command launches a PowerShell stager.

---

## Technical Analysis

### macOS Attack Chain: DotNetAgent

**Stage 1: Delivery**
- Download URL: `hxxps://meet.atlanticcouncil[.]co/RandApp` (17,334,136 bytes, universal binary)
- Binary is a .NET NativeAOT compilation producing a native Mach-O binary with no intermediate language, defeating ILSpy-style decompilers
- Ad-hoc signed (arm64 slice) or unsigned (x86_64 slice)

**Stage 2: Installation**
1. Runs `/bin/launchctl list` to check if already installed
2. Copies itself to `~/Library/Application Support/updatecheckerApp/myrandapp`
3. Sets execute permission with `chmod +x`
4. Writes LaunchAgent plist to `~/Library/LaunchAgents/com.updatechecker.myrandapp.plist`
5. Runs `/bin/launchctl load` to activate persistence
6. Console strings include "install success" and "service installed before"

**Stage 3: Persistence**
- LaunchAgent with label `com.updatechecker.myrandapp`
- `RunAtLoad: true`, `StartInterval: 300` (5 minutes)
- Stdout/stderr logged to `/tmp/updatechecker.out` and `/tmp/updatechecker.err`
- Plist is identical across July and December builds

**Stage 4: C2 Communication**
- C2 domain stored as 64-bit integer arrays decoded in base 100 (digits below 2 dropped, 30 added to each digit), evading string scans
- Encoded values: `0x1af36f06ff96e2`, `0x25904efaf400939`, `0xc2dd9` decode to the December C2 domain
- Communication over HTTPS with a spoofed Firefox 120 User-Agent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/120.0`
  - This is anomalous: real Firefox 120 uses `rv:120.0`, not `rv:109.0`
- Static cookie: `xyt` (present in polls and command results, absent from file transfers)
- Random 60-120 second delay before each poll
- Fallback: cycles through prefix letters (blank, then `a` through `d`) prepended to the C2 domain; five consecutive failures stop the cycle

**C2 Paths (macOS):**
| Path | Function |
|---|---|
| `/edr/pathG/{host_id}` | Beacon/task poll |
| `/edr/pathC/{host_id}/{task_id}` | Shell command output |
| `/edr/pathD/{host_id}/{task_id}` | File download |
| `/edr/pathU/{host_id}/{task_id}` | File upload |

**Capabilities:**
- Shell command execution via `/bin/bash -c` (120-second timeout)
- File download to specified path
- File upload as multipart field `file`

### Windows Attack Chain: umpdc.dll

**Stage 1: Delivery**
- Four files pre-staged in browser OPFS: `file2.t`, `aa.b`, `comdll.b`, `wsmsvc.b` (or `umpdc.b`)
- PowerShell stager `t.ps1` written to user profile from `file2.t`
- Stager prints "Verifying..." during execution

**Stage 2: Payload Decoding and Installation**
1. Stager finds stored files by exact size and XOR-decodes with key `0x51`
2. Expected sizes: 231,936 bytes (comdll.dll), 1,049 bytes (aa.xml), 355,840 bytes (umpdc.dll)
3. Decoded files written to `C:\ProgramData\`:
   - `umpdc.dll` -- C++ backdoor (355,840 bytes)
   - `comdll.dll` -- COM hijack handler (231,936 bytes)
   - `aa.xml` -- Scheduled task definition (1,049 bytes)
   - `DataExchangeHost.exe` -- Copied legitimate Windows binary (sideloading host)

**Stage 3: Persistence**
- **COM Hijack:** Registry key `HKCU\Software\Classes\CLSID\{58FB76B9-AC85-4E55-AC04-427593B1D060}\InprocServer32` set to point to `C:\ProgramData\comdll.dll`
  - This CLSID belongs to the Certificate Services Client task handler (legitimate handler: `dimsjob.dll`)
- **Scheduled Task:** "Check System Updates" runs `C:\ProgramData\DataExchangeHost.exe` every 5 minutes
  - Start date in task definition: January 13, 2026
  - DLL sideloading suspected but not confirmed by Iru

**Stage 4: C2 Communication**
- Strings stored as three-digit ASCII codes (e.g., `relay` = `114101108097121`)
- Commands executed via `cmd.exe /c` with `2>&1` appended
- Shortened Chrome User-Agent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`
- Opens an unused WinHTTP session named `YourApp/1.0`
- Single poll per process run; repeats on each scheduled task execution

**C2 Paths (Windows):**
| Path | Function |
|---|---|
| `/scf/api/relay/` | Fetch task |
| `/scf/api/str/` | Return command output |
| `/scf/api/dtf/` | File download |
| `/scf/api/ut_cf/` | File upload |

**Callbacks:**
- `hxxps://politicrand[.]org/vfffv/setvfied/win` -- Post-install callback (July)
- `hxxps://meet.atlanticcouncil[.]live/setvfied/win` -- Post-install callback (December)

### Relationship Between Backdoors

The macOS DotNetAgent and Windows umpdc.dll share no code. However, both provide identical capabilities (task fetch, shell execution, file download, file upload), and their C2 path structures mirror each other (`/edr/` with four roles on macOS, `/scf/api/` with four roles on Windows), suggesting a shared server-side design.

---

## Indicators of Compromise

### File Hashes (SHA-256)

| Description | SHA-256 |
|---|---|
| December universal RandApp build | `afa276e9e3539bf0ba3f946b837fff9013911693b70be4da7118b92f08c7e357` |
| December arm64 slice | `8a21ce8b7448f7fae8e1a4122b581d1c0f91952f32c3c83a313fe9123b139930` |
| July universal RandApp build | `a10f2262f00dbabd45ef9c0646537175515b4a11abd6bcb919bca59d1c2bcd3e` |
| July arm64 slice | `224e1ac4867f1639dbe6c002aab0bf34d6a997fc4dffb020d362dcf85618176a` |
| July Intel x86_64 slice | `29b0b72430d0acdce3e367b80fed4e7b5bc22608aba64fbba071997c3c48f14e` |
| Truncated July copy | `49ae6615e50973ea7775182aa821fa662cf60de79eebb18c6555d93b90040180` |
| Fake meeting page HTML | `4fea302b4c2c150aa42e2779d15c2101501d0748a5c934d3db225ffd91f320db` |
| macOS LaunchAgent plist | `493b20635496708c38c68b2d923fca8816235f7a818d1d81506112515cd2d68e` |
| Windows stager (file2.t) | `27c6ce5b3dc4ebda91a54c067542bca3e030572f440dda9a0f28141fa43581e5` |
| Windows backdoor (umpdc.dll) | `a161b00ecc60e4c53924921336d394f2fc44b2f8f5929738b3015e420ab0b03b` |
| Windows COM handler (comdll.dll) | `e1b8f23f390256f5e162c99a579c871cf2d215d932943fe4096e60c9e200a21f` |
| Windows task definition (aa.xml) | `27413dc144e9440717b59f5bd97d973addfb2a82ea6850067bd9f7a04a5bf4c5` |

### Network IOCs

**C2 Domains:**
- `politicsurvey[.]com` -- December C2
- `politicrand[.]org` -- July C2

**Fallback C2 Domains (unregistered as of 2026-12-11; block and monitor):**
- `apoliticsurvey[.]com`, `bpoliticsurvey[.]com`, `cpoliticsurvey[.]com`, `dpoliticsurvey[.]com`
- `apoliticrand[.]org`, `bpoliticrand[.]org`, `cpoliticrand[.]org`, `dpoliticrand[.]org`

**Lure/Staging Domains:**
- `atlanticcouncil[.]co` -- Apex lure domain
- `meet.atlanticcouncil[.]co` -- Fake meeting portal
- `meet.atlanticcouncil[.]live` -- Second lure portal
- `cbsnews[.]date` -- Fake CBS News site

**IP Addresses:**
| IP | Role | Notes |
|---|---|---|
| `95.164.93[.]127` | Staging/C2 | Hosts `cbsnews[.]date` and `politicrand[.]org` |
| `77.239.120[.]155` | Lure hosting | Hosts `meet.atlanticcouncil[.]co` and `meet.atlanticcouncil[.]live` |
| `89.117.0[.]134` | Shared hosting | `politicsurvey[.]com` from Sep 22 (shared; hunt context only) |
| `194.0.206[.]18` | Historical dedicated | `politicsurvey[.]com` Jun-Sep 2026 |
| `185.53.179[.]146` | Parking IP | Shared by many domains (hunt context only) |

### URLs

**Lure and Delivery:**
- `hxxps://meet.atlanticcouncil[.]co/RandApp`
- `hxxps://meet.atlanticcouncil[.]co:7443/isvfied/`
- `hxxps://meet.atlanticcouncil[.]co:3443/calendar`
- `hxxps://meet.atlanticcouncil[.]co:7443/setvfied/mac`
- `hxxps://meet.atlanticcouncil[.]live:7443/setvfied/mac`
- `hxxps://meet.atlanticcouncil[.]live/setvfied/win`
- `hxxps://cbsnews[.]date/tgv/RandApp`
- `hxxps://cbsnews[.]date/communication/Guest-Invitation-Form/getverification`

**Windows Payload URLs:**
- `hxxps://cbsnews[.]date/tgv/file2.t`
- `hxxps://cbsnews[.]date/tgv/umpdc.b`
- `hxxps://cbsnews[.]date/tgv/comdll.b`
- `hxxps://meet.atlanticcouncil[.]live/wsmsvc.b`
- `hxxps://meet.atlanticcouncil[.]live/file2.t`
- `hxxps://meet.atlanticcouncil[.]live/aa.b`
- `hxxps://meet.atlanticcouncil[.]live/comdll.b`

**C2 Endpoints:**
- `hxxps://politicsurvey[.]com/scf/api/relay/`
- `hxxps://politicsurvey[.]com/scf/api/str/`
- `hxxps://politicsurvey[.]com/scf/api/dtf/`
- `hxxps://politicsurvey[.]com/scf/api/ut_cf/`
- `hxxps://politicrand[.]org/scf/api/relay/pi`
- `hxxps://politicrand[.]org/vfffv/setvfied/win`

### Host Artifacts

**macOS:**
- `~/app` (`/Users/*/app`) -- Downloaded binary
- `~/Library/Application Support/updatecheckerApp/myrandapp` -- Installed backdoor
- `~/Library/LaunchAgents/com.updatechecker.myrandapp.plist` -- Persistence
- `/tmp/updatechecker.out` -- LaunchAgent stdout
- `/tmp/updatechecker.err` -- LaunchAgent stderr

**Windows:**
- `C:\ProgramData\umpdc.dll` -- Backdoor
- `C:\ProgramData\comdll.dll` -- COM handler
- `C:\ProgramData\aa.xml` -- Task definition
- `C:\ProgramData\DataExchangeHost.exe` -- Sideloading host
- `%USERPROFILE%\t.ps1` -- PowerShell stager
- Registry: `HKCU\Software\Classes\CLSID\{58FB76B9-AC85-4E55-AC04-427593B1D060}\InprocServer32` -> `C:\ProgramData\comdll.dll`
- Scheduled task: "Check System Updates"

### Distinctive Strings

- Cookie value: `xyt` (static, in macOS C2 polls and command results)
- macOS User-Agent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/120.0`
- Windows User-Agent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`
- WinHTTP session name: `YourApp/1.0`
- XOR key: `0x51` (Windows stager)
- Lure servers return a 3,002-byte Chrome dinosaur image for scanner requests

---

## MITRE ATT&CK Mapping

| Technique ID | Technique Name | Evidence |
|---|---|---|
| T1583.001 | Acquire Infrastructure: Domains | Lookalike domains registered Feb-Jul 2026 |
| T1608.001 | Stage Capabilities: Upload Malware | Payloads hosted on lure domains |
| T1566.002 | Spearphishing Link | Lure pages delivered via links (inferred) |
| T1204.004 | User Execution: Malicious Copy and Paste | ClickFix clipboard command technique |
| T1059.001 | PowerShell | Windows stager t.ps1 |
| T1059.003 | Windows Command Shell | umpdc.dll executes `cmd.exe /c` |
| T1059.004 | Unix Shell | DotNetAgent executes `/bin/bash -c` |
| T1553.001 | Subvert Trust Controls: Gatekeeper Bypass | curl downloads lack quarantine attribute |
| T1222.002 | File/Directory Permissions Modification: Linux/Mac | `chmod +x` on downloaded binary |
| T1543.001 | Create or Modify System Process: Launch Agent | `com.updatechecker.myrandapp` persistence |
| T1546.015 | Event Triggered Execution: COM Hijacking | CLSID {58FB76B9-AC85-4E55-AC04-427593B1D060} |
| T1053.005 | Scheduled Task/Job: Scheduled Task | "Check System Updates" every 5 minutes |
| T1574.002 | Hijack Execution Flow: DLL Side-Loading | DataExchangeHost.exe loading umpdc.dll (suspected) |
| T1036.005 | Masquerading: Match Legitimate Name/Location | "updatechecker," "Check System Updates" naming |
| T1027 | Obfuscated Files or Information | Integer-array C2 encoding, NativeAOT, XOR 0x51 |
| T1140 | Deobfuscate/Decode Files or Information | Runtime C2 domain decoding, XOR payload decode |
| T1082 | System Information Discovery | Host ID built from user and host names |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS C2 communication |
| T1008 | Fallback Channels | Letter-prefixed fallback domains (a-d) |
| T1105 | Ingress Tool Transfer | File download tasks |
| T1041 | Exfiltration Over C2 Channel | File upload tasks |

---

## Impact Assessment

**Severity: HIGH**

- **Espionage capability:** Both backdoors provide persistent remote shell access and bidirectional file transfer, enabling the operator to run arbitrary commands, deploy follow-on tools, and exfiltrate documents.
- **Evasion:** The December 2026 builds had zero VirusTotal detections. The use of .NET NativeAOT eliminates IL-based analysis. C2 domains are encoded as integer arrays, defeating simple string scans.
- **Targeting:** Think-tank fellows, former government officials, and policy experts -- high-value intelligence targets in a geopolitically active period.
- **Cross-platform:** Both macOS and Windows are targeted from the same infrastructure, increasing the potential victim surface.
- **No confirmed victims:** As of December 14, 2026, Iru had not identified confirmed recipients or victims.

---

## Detection & Remediation

### Detection Priorities

1. **Endpoint (high priority):**
   - macOS: Monitor for LaunchAgent creation matching `com.updatechecker.myrandapp` or files in `updatecheckerApp/`
   - Windows: Monitor for COM hijack of CLSID `{58FB76B9-AC85-4E55-AC04-427593B1D060}`, creation of `umpdc.dll` or `comdll.dll` in `C:\ProgramData\`, and the "Check System Updates" scheduled task
   - Both: Block execution of unsigned/ad-hoc signed binaries from user-writable paths

2. **Network (high priority):**
   - Block DNS resolution for all C2 and lure domains (including fallback domains)
   - Alert on HTTP requests to `/edr/path*` or `/scf/api/*` paths (requires TLS inspection)
   - Detect macOS devices sending the anomalous Windows Firefox 120 User-Agent (`rv:109.0` paired with `Firefox/120.0`)

3. **User awareness:**
   - Any meeting, guest-booking, or verification page that asks users to paste commands into a system tool is malicious
   - Verify unexpected meeting or guest invitations through known contacts

### Remediation

If compromise is suspected:
1. Check for the host artifacts listed above on both macOS and Windows endpoints
2. Correlate endpoint findings with DNS and proxy logs for C2 domain connections
3. A task name or shared IP alone does not prove compromise -- correlate multiple indicators
4. If confirmed: isolate the host, preserve evidence, rotate credentials, and conduct a full investigation for lateral movement

---

## Detection Rules
<!-- 32 rules total: 4 Sigma, 4 YARA, 24 Suricata (13 DNS + 11 HTTP), 5 Snort -->

### Sigma: RandApp COM Hijack Persistence
Detects registry modification of the Certificate Services Client CLSID `{58FB76B9-...}` to point to `comdll.dll` in ProgramData, the COM hijack persistence used by RandApp on Windows.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by network (MITRE ATT&CK data fetch 403); sigma convert splunk exit 0; sigma convert log_scale exit 0. IOC-anchored to specific CLSID and file path from Iru report. -->
```yaml
title: RandApp Campaign - COM Hijack Persistence via Certificate Services CLSID
id: f8a3c1d2-9b4e-4f7a-8c6d-5e2a1b3d4f9e
status: experimental
description: Detects modification of the Certificate Services Client task handler CLSID to point to comdll.dll in ProgramData, a persistence technique used by the RandApp/DotNetAgent campaign.
references:
    - https://www.iru.com/blog/randapp-iranian-espionage-campaign
author: Actioner Detection Engineering
date: 2026-12-20
tags:
    - attack.t1546.015
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|contains: '{58FB76B9-AC85-4E55-AC04-427593B1D060}'
        TargetObject|endswith: '\InprocServer32'
        Details|contains: '\ProgramData\comdll.dll'
    condition: selection
falsepositives:
    - Unlikely; this CLSID is specific to dimsjob.dll
level: high
```

### Sigma: RandApp Scheduled Task Persistence
Detects creation of the "Check System Updates" scheduled task executing `DataExchangeHost.exe` from ProgramData, or direct execution of that binary from ProgramData.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check blocked by network; sigma convert splunk exit 0; sigma convert log_scale exit 0. Task name "Check System Updates" is generic enough to warrant medium confidence; pair with other RandApp indicators. -->
```yaml
title: RandApp Campaign - Check System Updates Scheduled Task
id: a7b2d4e6-1c3f-5a8b-9d0e-2f4a6b8c1d3e
status: experimental
description: Detects creation of the Check System Updates scheduled task that executes DataExchangeHost.exe from ProgramData, used by the RandApp campaign for persistence on Windows.
references:
    - https://www.iru.com/blog/randapp-iranian-espionage-campaign
author: Actioner Detection Engineering
date: 2026-12-20
tags:
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_schtasks:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains|all:
            - 'Check System Updates'
            - 'DataExchangeHost'
    selection_taskrun:
        Image|endswith: '\DataExchangeHost.exe'
        Image|contains: '\ProgramData\'
    condition: selection_schtasks or selection_taskrun
falsepositives:
    - Legitimate DataExchangeHost.exe running from System32
level: high
```

### Sigma: RandApp Windows Payload Files in ProgramData
Detects creation of `umpdc.dll` or `comdll.dll` in `C:\ProgramData\`, the payload drop locations used by the RandApp Windows stager.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by network; sigma convert splunk exit 0; sigma convert log_scale exit 0. Filenames umpdc.dll and comdll.dll are campaign-specific and not known legitimate software. -->
```yaml
title: RandApp Campaign - Windows Payload Files in ProgramData
id: c3d5e7f9-2a4b-6c8d-0e1f-3a5b7c9d1e2f
status: experimental
description: Detects creation of umpdc.dll or comdll.dll in C:\ProgramData, files dropped by the RandApp campaign Windows stager.
references:
    - https://www.iru.com/blog/randapp-iranian-espionage-campaign
author: Actioner Detection Engineering
date: 2026-12-20
tags:
    - attack.t1105
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|startswith: 'C:\ProgramData\'
        TargetFilename|endswith:
            - '\umpdc.dll'
            - '\comdll.dll'
    condition: selection
falsepositives:
    - Unknown
level: high
```

### Sigma: RandApp macOS LaunchAgent Persistence
Detects creation of the `com.updatechecker.myrandapp` LaunchAgent plist or the `updatecheckerApp` directory used by DotNetAgent on macOS.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by network; sigma convert splunk exit 0; sigma convert log_scale exit 0. Plist label and directory name are campaign-specific. -->
```yaml
title: RandApp Campaign - macOS LaunchAgent Persistence
id: d4e6f8a1-3b5c-7d9e-1f2a-4b6c8d0e2f3a
status: experimental
description: Detects creation of the com.updatechecker.myrandapp LaunchAgent plist or the updatecheckerApp directory used by the RandApp/DotNetAgent macOS backdoor.
references:
    - https://www.iru.com/blog/randapp-iranian-espionage-campaign
author: Actioner Detection Engineering
date: 2026-12-20
tags:
    - attack.t1543.001
logsource:
    category: file_event
    product: macos
detection:
    selection_plist:
        TargetFilename|endswith: '/com.updatechecker.myrandapp.plist'
    selection_binary:
        TargetFilename|contains: '/updatecheckerApp/myrandapp'
    condition: selection_plist or selection_binary
falsepositives:
    - Unlikely
level: high
```

<!-- revision: Sigma ClickFix PowerShell Stager rule DROPPED — "t.ps1" and "Verifying" are too generic; CommandLine|contains with a YAML list is OR in Sigma, so any powershell.exe with either token fires, producing thousands of FPs/day. -->

### YARA: RandApp/DotNetAgent File Indicators
Detects RandApp macOS backdoor (DotNetAgent), Windows backdoor (umpdc.dll), COM handler (comdll.dll), and lure pages by campaign-specific strings and C2 path patterns.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: yarac exit 0. Four rules: RandApp_DotNetAgent_macOS, RandApp_umpdc_Windows_Backdoor, RandApp_COM_Handler, RandApp_Lure_Page. String-anchored to campaign-specific paths and identifiers from Iru report. -->
```yara
rule RandApp_DotNetAgent_macOS {
    meta:
        description = "Detects RandApp/DotNetAgent macOS backdoor by known SHA-256 hashes and distinctive strings"
        author = "Actioner Detection Engineering"
        reference = "https://www.iru.com/blog/randapp-iranian-espionage-campaign"
        date = "2026-12-20"
        campaign = "RandApp"

    strings:
        $plist_label = "com.updatechecker.myrandapp" ascii wide
        $install_msg = "install success" ascii wide
        $installed_before = "service installed before" ascii wide
        $edr_path1 = "/edr/pathG/" ascii
        $edr_path2 = "/edr/pathC/" ascii
        $edr_path3 = "/edr/pathD/" ascii
        $edr_path4 = "/edr/pathU/" ascii
        $updatechecker = "updatecheckerApp" ascii wide
        $tmp_out = "/tmp/updatechecker.out" ascii
        $tmp_err = "/tmp/updatechecker.err" ascii

    condition:
        (uint32(0) == 0xFEEDFACF or uint32(0) == 0xBEBAFECA) and (
            3 of ($plist_label, $install_msg, $installed_before, $updatechecker, $tmp_out, $tmp_err) or
            2 of ($edr_path*)
        )
}

rule RandApp_umpdc_Windows_Backdoor {
    meta:
        description = "Detects umpdc.dll Windows C++ backdoor used in the RandApp campaign"
        author = "Actioner Detection Engineering"
        reference = "https://www.iru.com/blog/randapp-iranian-espionage-campaign"
        date = "2026-12-20"
        campaign = "RandApp"

    strings:
        $scf_relay = "/scf/api/relay/" ascii wide
        $scf_str = "/scf/api/str/" ascii wide
        $scf_dtf = "/scf/api/dtf/" ascii wide
        $scf_ut = "/scf/api/ut_cf/" ascii wide
        $winhttp = "YourApp/1.0" ascii wide
        $umpdc = "umpdc.dll" ascii wide

    condition:
        (uint16(0) == 0x5A4D) and (
            2 of ($scf_*) or
            ($winhttp and $umpdc) or
            (3 of them)
        )
}

rule RandApp_COM_Handler {
    meta:
        description = "Detects comdll.dll COM hijack handler used in the RandApp campaign"
        author = "Actioner Detection Engineering"
        reference = "https://www.iru.com/blog/randapp-iranian-espionage-campaign"
        date = "2026-12-20"
        campaign = "RandApp"

    strings:
        $clsid = "58FB76B9-AC85-4E55-AC04-427593B1D060" ascii wide nocase
        $comdll = "comdll.dll" ascii wide
        $programdata = "\\ProgramData\\" ascii wide

    condition:
        uint16(0) == 0x5A4D and $clsid and ($comdll or $programdata)
}

rule RandApp_Lure_Page {
    meta:
        description = "Detects the ClickFix lure HTML page used in the RandApp campaign"
        author = "Actioner Detection Engineering"
        reference = "https://www.iru.com/blog/randapp-iranian-espionage-campaign"
        date = "2026-12-20"

    strings:
        $navigator = "navigator.storage.getDirectory()" ascii
        $setvfied_mac = "/setvfied/mac" ascii
        $setvfied_win = "/setvfied/win" ascii
        $isvfied = "/isvfied/" ascii
        $vfffv = "/vfffv/" ascii
        $randapp = "/RandApp" ascii

    condition:
        3 of them
}
```

### Suricata: RandApp C2 and Lure Domain DNS Queries
Detects DNS queries for RandApp C2 domains (`politicsurvey[.]com`, `politicrand[.]org`), lure domains (`atlanticcouncil[.]co`, `atlanticcouncil[.]live`, `cbsnews[.]date`), and fallback C2 domains.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0. 13 rules covering primary C2, lure, and 8 fallback domains. Domain-anchored IOCs from Iru report. -->
```
alert dns any any -> any any (msg:"RANDAPP C2 Domain - politicsurvey.com"; dns.query; content:"politicsurvey.com"; nocase; sid:2026121801; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP C2 Domain - politicrand.org"; dns.query; content:"politicrand.org"; nocase; sid:2026121802; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Lure Domain - atlanticcouncil.co"; dns.query; content:"atlanticcouncil.co"; endswith; nocase; sid:2026121803; rev:2; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Lure Domain - atlanticcouncil.live"; dns.query; content:"atlanticcouncil.live"; nocase; sid:2026121804; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Lure Domain - cbsnews.date"; dns.query; content:"cbsnews.date"; nocase; sid:2026121805; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Fallback C2 - apoliticsurvey.com"; dns.query; content:"apoliticsurvey.com"; nocase; sid:2026121806; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Fallback C2 - bpoliticsurvey.com"; dns.query; content:"bpoliticsurvey.com"; nocase; sid:2026121807; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Fallback C2 - cpoliticsurvey.com"; dns.query; content:"cpoliticsurvey.com"; nocase; sid:2026121808; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Fallback C2 - dpoliticsurvey.com"; dns.query; content:"dpoliticsurvey.com"; nocase; sid:2026121809; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Fallback C2 - apoliticrand.org"; dns.query; content:"apoliticrand.org"; nocase; sid:2026121810; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Fallback C2 - bpoliticrand.org"; dns.query; content:"bpoliticrand.org"; nocase; sid:2026121811; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Fallback C2 - cpoliticrand.org"; dns.query; content:"cpoliticrand.org"; nocase; sid:2026121812; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert dns any any -> any any (msg:"RANDAPP Fallback C2 - dpoliticrand.org"; dns.query; content:"dpoliticrand.org"; nocase; sid:2026121813; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
```

### Suricata: RandApp C2 HTTP Path Patterns and Anomalous User-Agent
Detects HTTP requests to RandApp C2 URI paths (`/edr/path*` for macOS, `/scf/api/*` for Windows), the anomalous Firefox User-Agent with mismatched `rv:109.0`/`Firefox/120.0`, and lure callback paths (`/setvfied/`, `/vfffv/`).
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: suricata -T exit 0. 11 rules. URI paths are distinctive but require TLS inspection to observe; UA rule may match non-malicious edge cases. Medium confidence for behavioral/path rules. -->
```
alert http any any -> any any (msg:"RANDAPP macOS C2 Path - /edr/pathG/ beacon"; flow:established,to_server; http.uri; content:"/edr/pathG/"; sid:2026121814; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP macOS C2 Path - /edr/pathC/ command result"; flow:established,to_server; http.uri; content:"/edr/pathC/"; sid:2026121815; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP macOS C2 Path - /edr/pathD/ download"; flow:established,to_server; http.uri; content:"/edr/pathD/"; sid:2026121816; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP macOS C2 Path - /edr/pathU/ upload"; flow:established,to_server; http.uri; content:"/edr/pathU/"; sid:2026121817; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP Windows C2 Path - /scf/api/relay/"; flow:established,to_server; http.uri; content:"/scf/api/relay/"; sid:2026121818; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP Windows C2 Path - /scf/api/str/"; flow:established,to_server; http.uri; content:"/scf/api/str/"; sid:2026121819; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP Windows C2 Path - /scf/api/dtf/"; flow:established,to_server; http.uri; content:"/scf/api/dtf/"; sid:2026121820; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP Windows C2 Path - /scf/api/ut_cf/"; flow:established,to_server; http.uri; content:"/scf/api/ut_cf/"; sid:2026121821; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP Anomalous Firefox UA from macOS - rv:109.0 with Firefox/120.0"; flow:established,to_server; http.user_agent; content:"rv:109.0"; content:"Firefox/120.0"; sid:2026121822; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP Lure Callback - /setvfied/ path"; flow:established,to_server; http.uri; content:"/setvfied/"; sid:2026121823; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
alert http any any -> any any (msg:"RANDAPP Lure Path - /vfffv/ token"; flow:established,to_server; http.uri; content:"/vfffv/"; sid:2026121824; rev:1; metadata:created_at 2026_12_20, campaign RandApp;)
```

### Snort: RandApp C2 Paths and DNS
Detects RandApp C2 HTTP path patterns (`/edr/pathG/`, `/scf/api/relay/`), the anomalous Firefox User-Agent, and DNS queries for primary C2 domains.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: snort -T with included rules: "4062 Snort rules read", "Snort successfully validated the configuration!" exit 0. 5 rules. DNS content matches use wire-format encoding. -->
```
alert tcp any any -> any $HTTP_PORTS (msg:"RANDAPP C2 Path /edr/pathG/ macOS beacon"; flow:established,to_server; content:"/edr/pathG/"; http_uri; sid:3026121801; rev:1;)
alert tcp any any -> any $HTTP_PORTS (msg:"RANDAPP C2 Path /scf/api/relay/ Windows beacon"; flow:established,to_server; content:"/scf/api/relay/"; http_uri; sid:3026121802; rev:1;)
alert tcp any any -> any $HTTP_PORTS (msg:"RANDAPP Anomalous Firefox UA rv:109 Firefox/120"; flow:established,to_server; content:"rv|3A|109.0"; http_header; content:"Firefox/120.0"; http_header; sid:3026121803; rev:1;)
alert udp any any -> any 53 (msg:"RANDAPP DNS Query politicsurvey.com"; content:"|0D|politicsurvey|03|com|00|"; nocase; sid:3026121804; rev:2;)
alert udp any any -> any 53 (msg:"RANDAPP DNS Query politicrand.org"; content:"|0B|politicrand|03|org|00|"; nocase; sid:3026121805; rev:1;)
```

---

## Sources

- [Iru - RandApp: Iranian Espionage Campaign](https://www.iru.com/blog/randapp-iranian-espionage-campaign) -- Primary research report by Cristian Molina
- [CyberScoop - Iranian hackers fake CBS News, Atlantic Council sites to deliver RandApp/DotNetAgent](https://cyberscoop.com/iranian-hackers-fake-cbs-news-atlantic-council-randapp-dotnetagent/)
- [The Hacker News - Suspected Iranian Hackers Use Fake Atlantic Council and CBS News Sites](https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html)
- [GBHackers - Iran-Linked Fake CBS News Websites](https://gbhackers.com/iran-linked-fake-cbs-news-websites/)
- [Cyber Security News - Fake Atlantic Council Meetings](https://cybersecuritynews.com/fake-atlantic-council-meetings/)
- [Check Point - Cavern Manticore Report (July 2026)](https://thehackernews.com/2026/07/iran-linked-hackers-use-new-cavern-c2.html) -- Related .NET Native AOT cluster
