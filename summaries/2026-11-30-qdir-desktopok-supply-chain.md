# Technical Analysis Report: Q-Dir / DesktopOK Supply-Chain Attack (2026-11-30)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-11-30
Version: 1.0

## Executive Summary

Attackers compromised the official distribution channel for Q-Dir and DesktopOK, two popular Windows desktop utilities by SoftwareOK (developer Nenad Hrg), injecting a Python-based remote access trojan (RAT) into the installers. The trojanized builds were distributed through the vendor's download page and auto-update mechanism, affecting Q-Dir versions 12.83.0.0, 12.84.0.0, and 12.85.0.0, as well as DesktopOK versions 12.82.0.0 and 12.85.0.0. The attack was first publicly disclosed by security researcher Bert de Jong of HOB ICT Security on November 12, 2026, with AhnLab ASEC publishing a detailed technical analysis on November 26, 2026.

The trojanized installer executes the legitimate utility to avoid suspicion while silently downloading a Python 3.9 runtime and RAT payload from the C2 staging domain `mail.c1a2[.]top`. The RAT establishes persistence via a scheduled task masquerading as a Microsoft Edge component (`\UPnp\MicrosoftEdge_dcntel`) and connects to `8.210.69[.]51:9876` for command-and-control. Capabilities include shell command execution, Python code execution, file transfer, screenshot capture, and enumeration of 1,206 security product processes. Chinese-language comments in the RAT source code suggest a Chinese-speaking developer, though formal attribution has not been made. The compromise mechanism for SoftwareOK's distribution infrastructure remains unknown.

## Background: Q-Dir and DesktopOK

Q-Dir (Quad Directory Explorer) is a freeware Windows file manager that provides a four-pane interface for navigating the filesystem. DesktopOK is a companion utility that saves and restores Windows desktop icon layouts. Both are developed by Nenad Hrg under the SoftwareOK brand and are widely distributed through the developer's website (`softwareok[.]com`) and third-party download portals. The tools have a substantial user base, particularly among Windows power users and IT administrators, making them attractive targets for a supply-chain attack. Neither tool has a known history of prior compromise.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| Unknown (before 2026-11-09) | Attackers compromise SoftwareOK distribution channel and replace installers with trojanized versions |
| 2026-11-09 | Microsoft Defender for Endpoint begins flagging binaries dropped by Q-Dir (per SecurityAura) |
| 2026-11-11 | Suspected hands-on-keyboard activity observed on compromised system (per Kostas) |
| 2026-11-12 | Bert de Jong (HOB ICT Security) publicly discloses a Python RAT in the Q-Dir 12.83 installer |
| 2026-11-16 | SecurityAura publishes MDE detection findings |
| 2026-11-16 | Kostas publishes persistence and hands-on-keyboard activity analysis |
| 2026-11-26 | AhnLab ASEC publishes detailed technical write-up |
| 2026-11-27 | The Hacker News publishes news coverage |
| 2026-11-28 | BleepingComputer publishes coverage |

## Root Cause: Compromise of Official Software Distribution Channel

The attackers replaced legitimate Q-Dir and DesktopOK installer binaries on the SoftwareOK website with trojanized versions. The exact method of compromise is unknown -- it could involve stolen credentials, web server compromise, or build pipeline injection. The trojanized installers were distributed both through direct downloads from the official page and through the built-in auto-update mechanism of existing legitimate installations. AhnLab confirmed that systems running older legitimate versions received malicious updates. Some reports indicate the trojanized installers carried a valid digital signature from the developer, further increasing trust.

## Technical Analysis of the Malicious Payload

### 1. Trojanized Installer (Initial Loader)

The trojanized installer is a modified version of the legitimate Q-Dir or DesktopOK installer. Key characteristics:

- **Size anomaly**: The malicious installer is approximately twice the size of the legitimate build
- **Signing status**: Some reports indicate the installer carried a valid developer signature; others note it was unsigned. Verification should rely on hash comparison.
- The installer embeds the legitimate application binary and drops it to `C:\Users\Public\` before executing it, so the user sees the expected program launch normally.

Affected versions with known malicious SHA-256 hashes:
- Q-Dir 12.83.0.0, 12.84.0.0, 12.85.0.0
- DesktopOK 12.82.0.0, 12.85.0.0

Not every file for each listed version was infected; a clean and a tampered installer can share the same version number.

### 2. Payload Staging and Extraction

After launching the legitimate binary as a decoy, the trojanized installer:

1. Downloads `7zr.exe` (legitimate 7-Zip standalone decompression tool) from `hxxps://mail[.]c1a2[.]top/dl/7zr[.]exe`
2. Downloads `dsv2_py39_agent.7z` (the RAT package with bundled Python 3.9 runtime) from `hxxps://mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z`
3. Extracts the archive using `7zr.exe` to the installation directory:
   - Primary: `C:\ProgramData\Microsoft\DeviceSync\b2\`
   - Fallback: `C:\ProgramData\DeviceSync\b2\`

The extracted payload includes:
- `py39\pythonw.exe` -- Python 3.9 windowless interpreter (legitimate, bundled to avoid requiring Python on the host)
- `py39\agent\py_client_dsv2.py` -- The Python RAT client script

### 3. C2 Infrastructure

- **Staging domain**: `mail[.]c1a2[.]top` -- used for payload download via HTTPS
- **C2 server**: `8[.]210[.]69[.]51` on TCP port `9876` -- used for RAT command-and-control
- The C2 IP is in the Alibaba Cloud (Aliyun) address range, consistent with the Chinese-language indicators found in the RAT source code.

### 4. Python RAT Capabilities

The RAT (`py_client_dsv2.py`) is a full-featured remote access trojan with the following capabilities:

- **Shell command execution**: Execute arbitrary Windows commands
- **Python code execution**: Run arbitrary Python code on the victim
- **File upload and download**: Transfer files to and from the victim system
- **Screenshot capture**: Take screenshots of the victim's desktop
- **System information collection**: Gather OS version, hostname, network adapters, and system metadata
- **Security product enumeration**: Compare running processes against an embedded list of 1,206 security product process names (AhnLab V3, ESTsecurity ALYac, Hauri ViRobot, CrowdStrike Falcon, SentinelOne, Cylance, Trend Micro, Avast, McAfee, ESET, Symantec, Kaspersky, Bitdefender, Sophos, Fortinet, Elastic Security, Cybereason, Malwarebytes, FireEye) and report findings to C2
- **Additional payload delivery**: AhnLab warns the RAT can download and install further malware

Chinese-language comments were found in the Python RAT source code and in the security product enumeration list, hinting at a Chinese-speaking developer or operator. Attribution to a known threat actor has not been established.

### 5. Hands-on-Keyboard Activity

Researcher Kostas observed suspected interactive activity on November 11, 2026, including:
- Reconnaissance commands (system enumeration)
- Network adapter enumeration
- `tasklist` checks for ToDesk-related processes (ToDesk is a Chinese remote control application)
- The commands suggest the attackers were checking whether ToDesk was installed, though actual use was not confirmed.

### 6. Persistence Mechanism

The RAT establishes persistence via a Windows scheduled task:

- **Task path**: `\UPnp\MicrosoftEdge_dcntel`
- **Command**: `"[Install Path]\py39\pythonw.exe" "[Install Path]\py39\agent\py_client_dsv2.py"`
- The task name masquerades as a Microsoft Edge telemetry component to blend into the task scheduler
- The RAT is installed independently from the utility program; uninstalling Q-Dir or DesktopOK does not remove the RAT or its persistence mechanism
- Deleting the RAT's install folder also does not remove the scheduled task entry

### 7. Anti-Forensics / Evasion Techniques

- Legitimate application execution as a decoy to minimize user suspicion
- Use of `pythonw.exe` (windowless) interpreter to avoid visible console windows
- Scheduled task name mimicking Microsoft Edge components
- Installation path under `ProgramData\Microsoft\` to blend with legitimate Microsoft paths
- Bundled Python runtime avoids dependency on system-installed Python, reducing detection footprint
- Security product enumeration to inform C2 operators about the defensive posture

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`, `c2[.]attacker[.]net`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`, `192.168[.]1[.]100`)

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| Q-Dir | 12.83.0.0 | Trojanized installer with embedded Python RAT loader |
| Q-Dir | 12.84.0.0 | Trojanized installer with embedded Python RAT loader |
| Q-Dir | 12.85.0.0 | Trojanized installer with embedded Python RAT loader |
| DesktopOK | 12.82.0.0 | Trojanized installer with embedded Python RAT loader |
| DesktopOK | 12.85.0.0 | Trojanized installer with embedded Python RAT loader |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Windows | Installer | 1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0 | Malicious installer (version varies) |
| Windows | Installer | 393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83 | Malicious installer (version varies) |
| Windows | Installer | 434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8 | Malicious installer (version varies) |
| Windows | Installer | 551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d | Malicious installer (version varies) |
| Windows | Installer | 5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a | Malicious installer (version varies) |
| Windows | C:\ProgramData\Microsoft\DeviceSync\b2\py39\agent\py_client_dsv2.py | Unknown | Python RAT client script |
| Windows | C:\ProgramData\Microsoft\DeviceSync\b2\py39\pythonw.exe | Unknown | Bundled Python 3.9 windowless interpreter |
| Windows | C:\Users\Public\Q-Dir.exe (or DesktopOK.exe) | Legitimate | Dropped legitimate binary as decoy |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | mail[.]c1a2[.]top | Payload staging -- downloads 7zr.exe and RAT package |
| Domain | c1a2[.]top | Parent domain of staging infrastructure |
| IP | 8[.]210[.]69[.]51:9876 | C2 server for Python RAT |
| URL Pattern | hxxps://mail[.]c1a2[.]top/dl/7zr[.]exe | 7-Zip download for payload extraction |
| URL Pattern | hxxps://mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z | RAT payload archive download |

### Behavioral

- `pythonw.exe` executing from `C:\ProgramData\Microsoft\DeviceSync\b2\py39\` or `C:\ProgramData\DeviceSync\b2\py39\`
- Scheduled task `\UPnp\MicrosoftEdge_dcntel` running `pythonw.exe` with `py_client_dsv2.py` argument
- `Q-Dir_AutoUpdate.exe` process spawning network downloads
- TCP connections to port 9876 from `pythonw.exe`
- Creation of directories under `C:\ProgramData\Microsoft\DeviceSync\` or `C:\ProgramData\DeviceSync\`
- Process enumeration comparing against ~1,206 security product names and reporting results externally

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Official Q-Dir and DesktopOK installers replaced with trojanized versions on vendor website |
| T1553.002 | Subvert Trust Controls: Code Signing | Trojanized installers reportedly carried valid developer certificate |
| T1105 | Ingress Tool Transfer | RAT payload (dsv2_py39_agent.7z) and 7zr.exe downloaded from mail[.]c1a2[.]top |
| T1059.006 | Command and Scripting Interpreter: Python | RAT executes via bundled Python 3.9 interpreter (pythonw.exe) |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Persistence via \UPnp\MicrosoftEdge_dcntel scheduled task |
| T1036.004 | Masquerading: Masquerade Task or Service | Scheduled task name mimics Microsoft Edge telemetry |
| T1518.001 | Software Discovery: Security Software Discovery | RAT enumerates 1,206 security product process names |
| T1113 | Screen Capture | RAT can capture screenshots |
| T1082 | System Information Discovery | RAT collects OS, hostname, and network adapter information |
| T1041 | Exfiltration Over C2 Channel | Collected data sent to C2 at 8[.]210[.]69[.]51:9876 |

## Impact Assessment

The impact is potentially significant due to the nature of the attack vector:

- **Breadth**: Q-Dir and DesktopOK are popular freeware utilities with a broad user base. Any user who downloaded or updated these programs during the trojanized distribution window is at risk. The exact number of affected users is unknown.
- **Depth**: The RAT provides full remote access, including command execution, file access, and the ability to deploy additional payloads, enabling deep compromise of affected systems.
- **Stealth**: The attack is highly stealthy -- legitimate software appears to work normally, the RAT runs windowless under a Microsoft Edge-mimicking task name, and the installation directory blends with legitimate Microsoft paths.
- **Korean targeting signal**: The heavy emphasis on Korean security products (AhnLab, ESTsecurity, Hauri, INCA Internet) in the enumeration list, combined with Q-Dir's popularity in South Korea, suggests at least partial targeting of Korean organizations.

## Detection & Remediation

### Immediate Detection

Check for the malicious scheduled task:
```powershell
Get-ScheduledTask -TaskPath "\UPnp\" -ErrorAction SilentlyContinue | Where-Object {$_.TaskName -eq "MicrosoftEdge_dcntel"}
```

Check for RAT installation directories:
```powershell
Test-Path "C:\ProgramData\Microsoft\DeviceSync\b2"
Test-Path "C:\ProgramData\DeviceSync\b2"
```

Check for suspicious pythonw.exe processes:
```powershell
Get-Process pythonw -ErrorAction SilentlyContinue | Where-Object {$_.Path -like "*DeviceSync*"}
```

Check for C2 connections:
```powershell
Get-NetTCPConnection -RemotePort 9876 -ErrorAction SilentlyContinue
```

Search firewall/proxy logs for the staging domain and C2 IP (live notation for direct copy-paste into search tools):
```
mail.c1a2.top
8.210.69.51
```

### Remediation

1. **Isolate**: Immediately isolate any system where indicators are found
2. **Remove persistence**: Delete the scheduled task `\UPnp\MicrosoftEdge_dcntel`
3. **Remove RAT files**: Delete `C:\ProgramData\Microsoft\DeviceSync\b2\` and `C:\ProgramData\DeviceSync\b2\` directories
4. **Verify installer integrity**: Compare SHA-256 hashes of installed Q-Dir/DesktopOK binaries against ASEC's published table of legitimate vs. malicious hashes
5. **Credential rotation**: Reset passwords and invalidate sessions for all users of compromised systems
6. **Full investigation**: Check for additional payloads, lateral movement, or data exfiltration. The RAT's ability to execute arbitrary code means deeper compromise is possible.
7. **Reimage**: For confirmed compromises, reimage the system rather than attempting piecemeal cleanup
8. **Network blocking**: Block `mail[.]c1a2[.]top`, `c1a2[.]top`, and `8[.]210[.]69[.]51` at the firewall/proxy

**Advisory note**: Uninstalling Q-Dir or DesktopOK does not remove the RAT. The RAT is installed separately and persists independently. Reinstalling these utilities without first removing the RAT and its scheduled task leaves the system compromised.

### Long-Term Hardening

- Implement application allowlisting (WDAC/AppLocker) to prevent execution of unexpected Python interpreters from ProgramData
- Centralize software deployment with hash verification rather than relying on vendor auto-update mechanisms
- Monitor for `pythonw.exe` or `python.exe` execution from non-standard paths across the fleet
- Audit scheduled tasks fleet-wide for entries under uncommon paths like `\UPnp\`

## Detection Rules

These detections target the Q-Dir/DesktopOK supply-chain attack's distinctive artifacts: the specific DeviceSync installation path, the MicrosoftEdge_dcntel scheduled task, the c1a2[.]top C2 domain, the C2 IP, and the RAT's characteristic file names. All rules are PoC/advisory-specific (default altitude). Compiles does not equal fires -- verify each rule against your telemetry pipeline.

### Sigma: Suspicious pythonw.exe Execution from DeviceSync Directory
Detects pythonw.exe running from the DeviceSync installation directory used by the Q-Dir/DesktopOK Python RAT.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check skipped (MITRE ATT&CK data fetch blocked by proxy); splunk convert 0; log_scale convert 0. Keys on specific DeviceSync\b2\py39 path unique to this campaign. -->
```yaml
title: Q-Dir DesktopOK RAT - pythonw.exe Execution from DeviceSync Path
id: 7a3b1f4e-9c82-4d6f-b5a3-e8d71c2f6049
status: experimental
description: >
    Detects execution of pythonw.exe from the DeviceSync directory used by the
    Python RAT delivered via trojanized Q-Dir and DesktopOK installers. The RAT
    installs to C:\ProgramData\Microsoft\DeviceSync\b2\ or C:\ProgramData\DeviceSync\b2\.
references:
    - https://asec.ahnlab.com/en/96827/
    - https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html
author: Actioner
date: 2026/11/30
tags:
    - attack.t1059.006
    - attack.t1195.002
logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|endswith: '\pythonw.exe'
    selection_path:
        Image|contains: '\DeviceSync\b2\'
    condition: selection_image and selection_path
falsepositives:
    - Legitimate software using a DeviceSync directory with an embedded Python runtime (unlikely)
level: high
```

### Sigma: Scheduled Task MicrosoftEdge_dcntel Created for RAT Persistence
Detects schtasks.exe creating the `\UPnp\MicrosoftEdge_dcntel` scheduled task used by the Q-Dir/DesktopOK RAT for persistence.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check skipped (MITRE ATT&CK data fetch blocked by proxy); splunk convert 0; log_scale convert 0. Task name and path are unique to this campaign. -->
```yaml
title: Q-Dir DesktopOK RAT - MicrosoftEdge_dcntel Scheduled Task Persistence
id: c4e82a19-5b3d-47f1-8e96-a2d30f7b5c14
status: experimental
description: >
    Detects creation of the scheduled task \UPnp\MicrosoftEdge_dcntel, which is
    used for persistence by the Python RAT delivered via trojanized Q-Dir and
    DesktopOK installers. The task masquerades as a Microsoft Edge component.
references:
    - https://asec.ahnlab.com/en/96827/
    - https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html
author: Actioner
date: 2026/11/30
tags:
    - attack.t1053.005
    - attack.t1036.004
logsource:
    category: process_creation
    product: windows
detection:
    selection_schtasks:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains|all:
            - 'MicrosoftEdge_dcntel'
            - '\UPnp'
    condition: selection_schtasks
falsepositives:
    - None known - this is a highly specific task name unique to this campaign
level: critical
```

### Sigma: File Creation of py_client_dsv2.py RAT Script
Detects creation of the py_client_dsv2.py file, the distinctive RAT client script from the Q-Dir/DesktopOK supply-chain attack.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check skipped (MITRE ATT&CK data fetch blocked by proxy); splunk convert 0; log_scale convert 0. Filename is unique to this RAT family. -->
```yaml
title: Q-Dir DesktopOK RAT - py_client_dsv2.py File Creation
id: f1d2e3a4-6b7c-48d9-9e0f-5a1b2c3d4e5f
status: experimental
description: >
    Detects creation of the py_client_dsv2.py file, the Python RAT client script
    delivered via trojanized Q-Dir and DesktopOK installers.
references:
    - https://asec.ahnlab.com/en/96827/
    - https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html
author: Actioner
date: 2026/11/30
tags:
    - attack.t1059.006
    - attack.t1105
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|endswith: '\py_client_dsv2.py'
    condition: selection
falsepositives:
    - Custom Python scripts with the exact same filename (very unlikely)
level: high
```

### Snort: HTTP Download of RAT Payload from mail.c1a2.top
Detects HTTP requests to the C2 staging domain mail.c1a2.top used to download the RAT payload archive and 7-Zip extractor.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -c /etc/snort/snort.conf -R rules -T exit 0. Keys on Host header containing the specific staging domain. -->
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - Q-Dir DesktopOK RAT Payload Download from mail.c1a2.top"; flow:established,to_server; content:"mail.c1a2.top"; http_header; fast_pattern; content:"/dl/"; http_uri; reference:url,asec.ahnlab.com/en/96827/; classtype:trojan-activity; sid:2100101; rev:1;)
```

### Snort: TCP Connection to Q-Dir DesktopOK RAT C2 Server
Detects outbound TCP connections to the known C2 IP 8.210.69.51 on port 9876.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -c /etc/snort/snort.conf -R rules -T exit 0. Direct IP:port match; will expire if C2 rotates. -->
```snort
alert tcp $HOME_NET any -> 8.210.69.51 9876 (msg:"Actioner - Q-Dir DesktopOK RAT C2 Connection to 8.210.69.51:9876"; flow:established,to_server; reference:url,asec.ahnlab.com/en/96827/; classtype:trojan-activity; sid:2100102; rev:1;)
```

### Suricata: DNS Query for C2 Domain c1a2.top
Detects DNS resolution requests for the c1a2.top domain used for RAT payload staging.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T -S rules -l /tmp/actioner exit 0. Matches any subdomain of c1a2.top. -->
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - Q-Dir DesktopOK RAT DNS Query for c1a2.top"; flow:to_server; dns.query; content:"c1a2.top"; nocase; fast_pattern; classtype:trojan-activity; reference:url,asec.ahnlab.com/en/96827/; metadata:author Actioner, created_at 2026-11-30; sid:2200101; rev:1;)
```

### Suricata: TLS Connection to mail.c1a2.top via SNI
Detects TLS connections with Server Name Indication matching the RAT staging domain mail.c1a2.top.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T -S rules -l /tmp/actioner exit 0. Specific SNI match for staging domain. -->
```suricata
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Q-Dir DesktopOK RAT TLS SNI to mail.c1a2.top"; flow:established,to_server; tls.sni; content:"mail.c1a2.top"; nocase; fast_pattern; classtype:trojan-activity; reference:url,asec.ahnlab.com/en/96827/; metadata:author Actioner, created_at 2026-11-30; sid:2200102; rev:1;)
```

### YARA: Q-Dir DesktopOK Python RAT Artifacts
Detects files containing distinctive strings from the Q-Dir/DesktopOK Python RAT, including the RAT script name, installation path markers, and the masquerading scheduled task name.
**Status:** compile ✅ compiles · confidence: high · sample: fired ✓
<!-- audit: yarac exit 0. Sample test: fired on positive (4/7 strings matched from published indicators), quiet on negative. Requires 3-of-7 distinctive campaign strings, reducing FP risk. -->
```yara
rule Supply_Chain_QDir_DesktopOK_Python_RAT
{
    meta:
        description = "Detects Q-Dir/DesktopOK supply-chain Python RAT via distinctive strings: script name, install path, scheduled task"
        author = "Actioner"
        date = "2026-11-30"
        reference = "https://asec.ahnlab.com/en/96827/"
        severity = "high"

    strings:
        $rat_script = "py_client_dsv2" ascii wide nocase
        $archive = "dsv2_py39_agent" ascii wide nocase
        $task_name = "MicrosoftEdge_dcntel" ascii wide
        $install_path = "DeviceSync\\b2" ascii wide nocase
        $c2_domain = "c1a2.top" ascii wide nocase
        $c2_ip = "8.210.69.51" ascii wide
        $update_exe = "Q-Dir_AutoUpdate" ascii wide

    condition:
        3 of them
}
```

## Lessons Learned

1. **Supply-chain attacks on small vendors**: This attack demonstrates that even niche, single-developer utility programs can be viable supply-chain targets. The personal software ecosystem, where individual developers distribute utilities directly through personal websites, lacks the security infrastructure of larger software vendors.

2. **Auto-update as an attack vector**: The built-in update mechanism turned into a delivery pipeline for malware. Organizations should validate update integrity independently rather than trusting vendor-provided auto-update mechanisms for software outside their managed deployment pipeline.

3. **Signed does not mean safe**: Even if the trojanized installer carried a valid signature, the signing key may have been compromised as part of the attack. Code signing provides authenticity assurance only if the signing infrastructure itself is secure.

4. **Bundled interpreters evade detection**: By bundling Python 3.9 with the RAT, the attackers ensured the malware works on any Windows system without requiring Python to be installed, and the Python interpreter itself is a legitimate binary that may not trigger security alerts.

5. **Removal complexity**: The deliberate separation of the RAT from the utility program means that standard uninstall/reinstall remediation is insufficient. Defenders must specifically target the RAT's persistence and file system artifacts.

## Sources

<!-- Every source MUST be a markdown link [Name](URL). A source without a URL is a bug. -->

- [AhnLab ASEC Analysis](https://asec.ahnlab.com/en/96827/) -- primary technical analysis with file hashes, IOCs, and execution chain detail
- [The Hacker News](https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html) -- news coverage citing AhnLab, SecurityAura, Kostas, and Bert de Jong
- [BleepingComputer](https://www.bleepingcomputer.com/news/security/q-dir-and-desktopok-windows-utilities-compromised-to-push-python-rat/) -- news coverage with researcher attribution and timeline
- [SecurityAura on X](https://x.com/SecurityAura/status/2122355975726276646) -- Microsoft Defender for Endpoint detection findings
- [Kostas on X](https://x.com/Kostastsale/status/2122403027307114902) -- persistence and hands-on-keyboard activity analysis
- [WindowsForum Analysis](https://windowsforum.com/news/q-dir-and-desktopok-supply-chain-attack-delivers-python-rat-through-installers-and-updates.454457/) -- detailed remediation steps and additional context

<!-- revision: v1.0 — removed redundant \DeviceSync\b2\py39\ from Sigma rule 1 selection_path (superset entry covers it); added live-notation caveat to remediation search block; promoted from draft. -->

---
*Report generated by Actioner*
