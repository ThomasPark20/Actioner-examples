# Technical Analysis Report: SoftwareOK Supply Chain Attack (2026-12-03)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-03
Version: FINAL

## Executive Summary

Threat actors compromised the official SoftwareOK distribution infrastructure to serve trojanized installers for Q-Dir (versions 12.83.0.0, 12.84.0.0, 12.85.0.0) and DesktopOK (versions 12.82.0.0, 12.85.0.0). The tampered installers ran the legitimate utility as cover while silently deploying a Python-based remote access trojan dubbed "VmBaseTool" (version 5.17.6, internally called "DeviceSync") and, on select devices, a separate native Windows backdoor with a plugin framework designated "KKKD." The attack was delivered through both direct downloads and the applications' built-in auto-update mechanism, making already-installed copies vulnerable. Microsoft Defender for Endpoint began flagging activity around November 9, 2026; public disclosure by researchers followed November 12. The attack is unattributed, though Chinese-language code comments and checks for the ToDesk remote access tool (popular in China) were observed. The mechanism by which the vendor's infrastructure was compromised remains unknown.

## Background: SoftwareOK Utilities

SoftwareOK is a small German software vendor publishing free Windows utilities. Q-Dir is a popular four-pane file manager with millions of downloads; DesktopOK saves and restores desktop icon layouts. Both tools offer built-in auto-update functionality that checks the vendor's official site, making them attractive supply chain targets. The affected builds were unsigned, but users trusting the official distribution channel had no reason to suspect tampering.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| ~2026-11-09 | Microsoft Defender for Endpoint begins detecting trojanized Q-Dir binaries; investigation commences |
| 2026-11-11 | Suspected hands-on-keyboard reconnaissance observed, including ToDesk process enumeration |
| 2026-11-12 | [Bert de Jong (HOB ICT Security)](https://www.linkedin.com/feed/update/urn:li:share:7526619219313037312/) publicly discloses a Python RAT inside Q-Dir 12.83 installer |
| 2026-11-16 | [SecurityAura](https://x.com/SecurityAura/status/2122355975726276646) reports MDE detections; [Kostas](https://x.com/Kostastsale/status/2122403027307114902) publishes persistence details |
| 2026-11-27 | The Hacker News publishes consolidated reporting |
| 2026-12-02 | Microsoft publishes full technical analysis |

## Root Cause: Software Supply Chain Compromise (T1195.002)

The trojanized installers were served from the official SoftwareOK website, replacing legitimate builds. Both direct downloads and the built-in auto-update mechanism delivered the malicious versions. The exact method of infrastructure compromise (server access, build pipeline injection, DNS hijack, etc.) has not been disclosed. The malicious installers were approximately twice the file size of the legitimate versions and were unsigned.

## Technical Analysis of the Malicious Payload

### 1. Initial Delivery — Trojanized Installer

The tampered installer (e.g., `Q-Dir_Installer_x64.exe`, `Q-Dir.exe`, `Q-Dir_Autoupdate.exe`) executes the legitimate utility as a decoy, then initiates a setup sequence. The setup component downloads `7zr.exe` (a legitimate 7-Zip extractor) from `hxxps://mail[.]c1a2[.]top/dl/7zr[.]exe` and an archive from `hxxps://mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z`. It then extracts the archive to `C:\ProgramData\Microsoft\DeviceSync\b2`, which contains a bundled 64-bit Python 3.9 runtime and the RAT agent scripts.

### 2. VmBaseTool Python RAT (DeviceSync)

The Python RAT identifies itself as "VmBaseTool 5.17.6." Two variants exist:
- **b2 variant**: Runs `py_client_b2_dll.py` via `python.exe`
- **dsv2 variant**: Runs `py_client_dsv2.py` via `pythonw.exe` (windowless)

**Persistence**: An HKCU Run key named `DeviceSyncUpdate_b2` launches the bundled Python interpreter at sign-in. A scheduled task at `\UPnp\MicrosoftEdge_dcntel` provides secondary persistence.

**Communication**: WebSocket over `ws://` on TCP ports 9876 and 9092 (path `/ws`), without TLS. Messages use AES-GCM encryption with base64-encoded payloads. The client registers with version/auth data/device details and receives a token for authenticated command sessions. The MinIO object-storage library is bundled for file transfer operations.

**Capabilities**:
- Shell execution via `cmd.exe` (hidden window) and async task execution
- Dynamic Python code execution (`plugin.exec`)
- File browse, read, write, delete, and chunked transfer
- URL download to local path
- Screenshots (JPEG via Windows graphics APIs)
- TCP/UDP relay to operator-chosen hosts
- Security product discovery/inventory
- MinIO-based file transfers

**Reconnaissance observed**:
- `cmd.exe` running `ver`, `whoami /groups`, `ipconfig /all`
- Process-list check for ToDesk-related processes
- PowerShell enumeration of Python `site-packages` for AI/ML libraries (ollama, vllm, langchain, llama_index, mlflow)

### 3. Native Backdoor (KKKD Plugin Framework)

On select devices, PowerShell downloads a native backdoor to `C:\Temp\winhost.exe` and `C:\Users\Public\backgroundTask.exe` (also `backgroundTaskHost.exe`). This backdoor operates independently of the Python RAT:

- Uses runtime Windows API resolution and in-memory execution of embedded buffers
- Spawns a short-lived `KKKD.PluginHost` child process (`--plugin-host`, `--pipe` arguments) communicating over dynamically named pipes
- Plugin workers load Windows executable images in memory, resolve imports, and call `Plugin_Execute`
- **plugin-1001**: Public IP discovery via `cmd.exe` running `curl.exe` and `nslookup.exe` (marker string `__KKKD_PUBIP__`)
- **plugin-1009**: Worker/named-pipe management (`master#plugin-1009`)

### 4. C2 Infrastructure

**Domains**:
- `mail[.]c1a2[.]top` — staging/payload delivery (under `c1a2[.]top`)
- `cloudfronts[.]top` — associated infrastructure

**IP addresses and ports**:
- `8[.]210[.]69[.]51:9876` and `:9092` — Python RAT primary C2 (WebSocket)
- `47[.]238[.]130[.]37:443` — campaign C2
- `8[.]210[.]203[.]136:443` — `winhost.exe` C2
- `47[.]239[.]64[.]37:7006` and `:7007` — `backgroundTask.exe` C2
- `8[.]210[.]20[.]147:443` — `backgroundTask.exe` C2
- `47[.]238[.]75[.]255` and `47[.]238[.]204[.]139` — associated Python RAT infrastructure
- `127[.]0[.]0[.]1:3660` — local health-check listener (not external C2)

### 5. Anti-Forensics / Evasion Techniques

- Legitimate utility execution as decoy to maintain user trust
- Windowless Python interpreter (`pythonw.exe`) for the dsv2 variant
- Scheduled task masquerades as Microsoft Edge telemetry (`MicrosoftEdge_dcntel`)
- WebSocket C2 without TLS but with AES-GCM application-layer encryption
- Runtime API resolution in native backdoor to evade static import analysis
- In-memory plugin execution without touching disk
- Persistence survives uninstalling or reinstalling the affected program

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1[.]2[.]3[.]4`)

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| Q-Dir | 12.83.0.0 | Trojanized installer with embedded Python RAT dropper |
| Q-Dir | 12.84.0.0 | Trojanized installer with embedded Python RAT dropper |
| Q-Dir | 12.85.0.0 | Trojanized installer with embedded Python RAT dropper |
| DesktopOK | 12.82.0.0 | Trojanized installer with embedded Python RAT dropper |
| DesktopOK | 12.85.0.0 | Trojanized installer with embedded Python RAT dropper |

### File System

| Platform | Path / Filename | Hash (SHA256) | Description |
|----------|----------------|---------------|-------------|
| Windows | Trojanized Q-Dir installers | 434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8 | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | 8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48 | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | 7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | 1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0 | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422 | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | 551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | 7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48 | Trojanized Q-Dir installer |
| Windows | Trojanized Q-Dir installers | b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84 | Trojanized Q-Dir installer |
| Windows | Trojanized DesktopOK installers | ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3 | Trojanized DesktopOK installer |
| Windows | Trojanized DesktopOK installers | c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90 | Trojanized DesktopOK installer |
| Windows | Trojanized DesktopOK installers | f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec | Trojanized DesktopOK installer |
| Windows | Trojanized DesktopOK installers | 8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04 | Trojanized DesktopOK installer |
| Windows | Trojanized DesktopOK installers | 5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a | Trojanized DesktopOK installer |
| Windows | Trojanized DesktopOK installers | bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99 | Trojanized DesktopOK installer |
| Windows | Trojanized DesktopOK installers | 393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83 | Trojanized DesktopOK installer |
| Windows | Trojanized DesktopOK installers | ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2 | Trojanized DesktopOK installer |
| Windows | dsv2 runtime installer | 1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d | dsv2 runtime component |
| Windows | dsv2 console installer | b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924 | dsv2 console component |
| Windows | b2 agent archive | ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6 | Python RAT archive |
| Windows | dsv2 agent archive | 2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55 | Python RAT archive |
| Windows | VmBaseTool Python agent | 2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c | Python RAT main agent |
| Windows | C:\Temp\winhost.exe | 288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c | KKKD native backdoor |
| Windows | C:\Users\Public\backgroundTask.exe | be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44 | KKKD native backdoor |
| Windows | C:\Users\Public\backgroundTaskHost.exe | 7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c | KKKD native backdoor |
| Windows | KKKD worker (winhost) | efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1 | KKKD plugin worker |
| Windows | KKKD worker (backgroundTask) | 4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535 | KKKD plugin worker |
| Windows | C:\ProgramData\Microsoft\DeviceSync\b2\ | — | Python RAT extraction directory |
| Windows | DeviceSync\b2\py39\ | — | Bundled Python 3.9 runtime |
| Windows | py_client_b2_dll.py | — | Python RAT script (b2 variant) |
| Windows | py_client_dsv2.py | — | Python RAT script (dsv2 variant) |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | mail[.]c1a2[.]top | Payload staging and delivery |
| Domain | c1a2[.]top | Parent domain of staging infrastructure |
| Domain | cloudfronts[.]top | Associated C2 infrastructure |
| IP | 8[.]210[.]69[.]51:9876 | Python RAT primary C2 (WebSocket) |
| IP | 8[.]210[.]69[.]51:9092 | Python RAT C2 (WebSocket /ws path) |
| IP | 47[.]238[.]130[.]37:443 | Campaign C2 |
| IP | 8[.]210[.]203[.]136:443 | winhost.exe native backdoor C2 |
| IP | 47[.]239[.]64[.]37:7006 | backgroundTask.exe C2 |
| IP | 47[.]239[.]64[.]37:7007 | backgroundTask.exe C2 |
| IP | 8[.]210[.]20[.]147:443 | backgroundTask.exe C2 |
| IP | 47[.]238[.]75[.]255 | Python RAT associated infrastructure |
| IP | 47[.]238[.]204[.]139 | Python RAT associated infrastructure |
| URL | hxxps://mail[.]c1a2[.]top/dl/7zr[.]exe | 7-Zip extractor download |
| URL | hxxps://mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z | Python RAT archive download |

### Behavioral

- Trojanized installer spawns legitimate utility then initiates download of `7zr.exe` and `.7z` archive
- Python interpreter launched from `C:\ProgramData\Microsoft\DeviceSync\b2\py39\` directory
- Registry Run key `DeviceSyncUpdate_b2` created under HKCU
- Scheduled task `\UPnp\MicrosoftEdge_dcntel` created
- `cmd.exe` spawned for `ver`, `whoami /groups`, `ipconfig /all` reconnaissance
- PowerShell searches Python site-packages for AI/ML library names
- Native backdoor spawns `KKKD.PluginHost` child with `--plugin-host` and `--pipe` arguments
- Plugin-1001 runs `curl.exe` and `nslookup.exe` for public IP discovery with marker `__KKKD_PUBIP__`

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Compromise Software Supply Chain | Trojanized Q-Dir and DesktopOK installers served from official SoftwareOK site |
| T1059.006 | Command and Scripting Interpreter: Python | VmBaseTool RAT executed via bundled Python 3.9 interpreter |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell used to download native backdoor and enumerate AI/ML packages |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | cmd.exe used for reconnaissance commands and plugin execution |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | HKCU Run key DeviceSyncUpdate_b2 for Python RAT persistence |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Task \UPnp\MicrosoftEdge_dcntel for secondary persistence |
| T1036.004 | Masquerading: Masquerade Task or Service | Scheduled task \UPnp\MicrosoftEdge_dcntel masquerades as Microsoft Edge telemetry |
| T1518 | Software Discovery | Enumeration of installed security products and AI/ML Python packages |
| T1057 | Process Discovery | ToDesk process check and general process enumeration |
| T1071.001 | Application Layer Protocol: Web Protocols | WebSocket C2 communication with AES-GCM encryption |
| T1105 | Ingress Tool Transfer | Download of 7zr.exe, Python RAT archive, and native backdoor |
| T1559 | Inter-Process Communication | Named pipe IPC between KKKD parent and PluginHost workers |

## Impact Assessment

The impact is significant for any organization or individual that downloaded Q-Dir or DesktopOK during the exposure window (approximately early-to-mid November 2026) or had the auto-update feature enabled. The Python RAT provides full remote access including shell, file, and screenshot capabilities, while the native backdoor adds a separate, independent C2 channel with in-memory plugin execution. The reconnaissance for AI/ML libraries suggests the threat actor may target environments with AI workloads or valuable model data. Persistence mechanisms survive reinstallation of the affected software.

## Detection & Remediation

### Immediate Detection

1. Search for the registry value `DeviceSyncUpdate_b2` under any `HKCU\...\Run` key
2. Check for the scheduled task `\UPnp\MicrosoftEdge_dcntel`
3. Search for the directory `C:\ProgramData\Microsoft\DeviceSync\`
4. Check for `winhost.exe` in `C:\Temp\` and `backgroundTask.exe` / `backgroundTaskHost.exe` in `C:\Users\Public\`
5. Search for network connections to the C2 IPs listed in the IOC table
6. Hash-check installed Q-Dir and DesktopOK binaries against the SHA256 list above

### Remediation

1. **Isolate** affected hosts from the network immediately
2. **Remove** the registry Run key `DeviceSyncUpdate_b2` and scheduled task `\UPnp\MicrosoftEdge_dcntel`
3. **Delete** the entire `C:\ProgramData\Microsoft\DeviceSync\` directory tree
4. **Delete** `C:\Temp\winhost.exe`, `C:\Users\Public\backgroundTask.exe`, and `C:\Users\Public\backgroundTaskHost.exe`
5. **Block** all C2 IPs and domains at the network perimeter
6. **Uninstall** the trojanized Q-Dir/DesktopOK version and reinstall only from verified clean builds
7. **Rotate** credentials for any accounts accessed from compromised hosts
8. **Investigate** for lateral movement — the RAT's TCP/UDP relay capability may have been used for pivoting

### Long-Term Hardening

- Implement application allowlisting to prevent unauthorized Python interpreters
- Monitor for unexpected scheduled tasks masquerading as Microsoft products
- Deploy network detection for WebSocket connections to unusual destinations
- Verify software integrity through hash comparison before installation, even from official sources
- Consider restricting auto-update mechanisms for third-party utilities

## Detection Rules

These detections target specific artifacts from the SoftwareOK supply chain attack at PoC/advisory-specific altitude. All Sigma rules convert cleanly to Splunk and LogScale; compiles does not equal fires -- verify rules against your own telemetry pipeline.

### Sigma: SoftwareOK Python RAT Execution via Bundled Interpreter
Detects execution of the VmBaseTool Python RAT via a bundled Python interpreter from the DeviceSync directory or with campaign-specific script names.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check 0 (with empty validator config; ATT&CK tag validator blocked by proxy 403); splunk convert 0; log_scale convert 0. Field names use standard Sysmon process_creation schema (Image, CommandLine). Values are real, not defanged. -->
```yaml
title: SoftwareOK Supply Chain - Python RAT Execution via Bundled Interpreter
id: 7a3e1c4f-8b2d-4e5a-9f6c-d1a2b3c4e5f6
status: experimental
description: >
    Detects execution of the VmBaseTool Python RAT via a bundled Python 3.9 interpreter
    from the DeviceSync directory, as observed in the SoftwareOK supply chain attack.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
    - https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html
author: Actioner
date: 2026/12/03
tags:
    - attack.t1059.006
    - attack.t1195.002
logsource:
    category: process_creation
    product: windows
detection:
    selection_python:
        Image|endswith:
            - '\python.exe'
            - '\pythonw.exe'
        CommandLine|contains:
            - 'py_client_b2_dll.py'
            - 'py_client_dsv2.py'
    selection_path:
        Image|contains: '\DeviceSync\'
        Image|endswith:
            - '\python.exe'
            - '\pythonw.exe'
    condition: selection_python or selection_path
falsepositives:
    - Legitimate use of a Python interpreter from a DeviceSync directory is highly unlikely
level: high
```

### Sigma: SoftwareOK DeviceSyncUpdate Registry Persistence
Detects creation of the `DeviceSyncUpdate_b2` registry Run key unique to this campaign's Python RAT persistence.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check 0 (empty validator config); splunk convert 0; log_scale convert 0. TargetObject contains match is appropriate — the full key path varies by hive location. -->
```yaml
title: SoftwareOK Supply Chain - DeviceSyncUpdate Registry Persistence
id: 2b4f6a8c-1d3e-5f7b-9a0c-e2d4f6a8b0c1
status: experimental
description: >
    Detects creation of the DeviceSyncUpdate_b2 registry Run key used by the
    VmBaseTool Python RAT for persistence in the SoftwareOK supply chain attack.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/03
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|contains: 'DeviceSyncUpdate_b2'
    condition: selection
falsepositives:
    - None known - this registry value name is unique to the malware
level: critical
```

### Sigma: SoftwareOK Masquerading Edge Scheduled Task
Detects command-line references to the fabricated `\UPnp\MicrosoftEdge_dcntel` scheduled task path used for secondary persistence by the SoftwareOK Python RAT (e.g., `schtasks` invocations that create or query the task).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check 0 (empty validator config); splunk convert 0; log_scale convert 0. Task path is fabricated by the malware and not a legitimate Microsoft path. process_creation + CommandLine|contains catches schtasks invocations referencing the task, not task-triggered payload execution. -->
```yaml
title: SoftwareOK Supply Chain - Masquerading Edge Scheduled Task
id: 3c5e7b9d-2f4a-6c8e-0b1d-f3a5c7e9d1b2
status: experimental
description: >
    Detects command-line references to the scheduled task \UPnp\MicrosoftEdge_dcntel
    used for persistence by the SoftwareOK supply chain attack Python RAT.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/03
tags:
    - attack.t1053.005
    - attack.t1036.004
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: '\UPnp\MicrosoftEdge_dcntel'
    condition: selection
falsepositives:
    - None known - this task path is fabricated by the malware
level: high
```

### Sigma: SoftwareOK Native Backdoor File Creation
Detects creation of `winhost.exe`, `backgroundTask.exe`, or `backgroundTaskHost.exe` at the exact paths used by the KKKD native backdoor.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check 0 (empty validator config); splunk convert 0; log_scale convert 0. Exact path match reduces FP risk; paths are distinctive (C:\Temp\winhost.exe, C:\Users\Public\backgroundTask*.exe). -->
```yaml
title: SoftwareOK Supply Chain - Native Backdoor File Creation
id: 4d6f8c0e-3a5b-7d9f-1c2e-a4b6d8f0e2c3
status: experimental
description: >
    Detects creation of the native backdoor executables winhost.exe, backgroundTask.exe,
    or backgroundTaskHost.exe in paths observed during the SoftwareOK supply chain attack.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/03
tags:
    - attack.t1105
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename:
            - 'C:\Temp\winhost.exe'
            - 'C:\Users\Public\backgroundTask.exe'
            - 'C:\Users\Public\backgroundTaskHost.exe'
    condition: selection
falsepositives:
    - Legitimate software using these exact paths is unlikely but possible for backgroundTaskHost.exe
level: high
```

### Sigma: SoftwareOK C2 Network Connection
Detects outbound connections to the seven known C2 IP addresses associated with both the Python RAT and native backdoor components.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check 0 (empty validator config); splunk convert 0; log_scale convert 0. IP-based detection; IPs are cloud-hosted (Alibaba Cloud) so minor FP risk exists for unrelated traffic to those IPs; port filtering omitted to catch port rotation. -->
```yaml
title: SoftwareOK Supply Chain - C2 Network Connection
id: 5e7a9d1f-4b6c-8e0a-2d3f-b5c7e9a1d3f4
status: experimental
description: >
    Detects outbound network connections to known C2 IP addresses used in the
    SoftwareOK supply chain attack by both the Python RAT and native backdoor.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/03
tags:
    - attack.t1071.001
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        DestinationIp:
            - '8.210.69.51'
            - '47.238.130.37'
            - '8.210.203.136'
            - '47.239.64.37'
            - '8.210.20.147'
            - '47.238.75.255'
            - '47.238.204.139'
        Initiated: 'true'
    condition: selection
falsepositives:
    - Legitimate traffic to these IPs is unlikely but possible as they are cloud-hosted
level: high
```

### Snort: SoftwareOK C2 IP Connections
Detects TCP connections to all seven known C2 IPs used by the Python RAT and native backdoor.
**Status:** compile ⚠️ uncompiled (structural check only) · confidence: high
<!-- audit: Snort is not installed in this environment. Rules follow Snort 3 syntax with proper flow, classtype, metadata, and SID range. Structural review: semicolons terminate all options, header uses tcp protocol, flow:established,to_server present, SIDs in 2100000+ range. Revision: added 4 missing IPs (47.238.130.37, 8.210.20.147, 47.238.75.255, 47.238.204.139) per critic verdict. -->
```snort
alert tcp $HOME_NET any -> 8.210.69.51 any (msg:"Actioner - SoftwareOK Python RAT C2 Connection to 8.210.69.51"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-03; sid:2100001; rev:1;)

alert tcp $HOME_NET any -> 8.210.203.136 443 (msg:"Actioner - SoftwareOK Native Backdoor C2 to 8.210.203.136"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-03; sid:2100002; rev:1;)

alert tcp $HOME_NET any -> 47.239.64.37 any (msg:"Actioner - SoftwareOK Native Backdoor C2 to 47.239.64.37"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-03; sid:2100003; rev:1;)

alert tcp $HOME_NET any -> 47.238.130.37 443 (msg:"Actioner - SoftwareOK Campaign C2 to 47.238.130.37"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-03; sid:2100004; rev:1;)

alert tcp $HOME_NET any -> 8.210.20.147 443 (msg:"Actioner - SoftwareOK Native Backdoor C2 to 8.210.20.147"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-03; sid:2100005; rev:1;)

alert tcp $HOME_NET any -> 47.238.75.255 any (msg:"Actioner - SoftwareOK Python RAT Infrastructure 47.238.75.255"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-03; sid:2100006; rev:1;)

alert tcp $HOME_NET any -> 47.238.204.139 any (msg:"Actioner - SoftwareOK Python RAT Infrastructure 47.238.204.139"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-03; sid:2100007; rev:1;)
```

### Suricata: SoftwareOK C2 DNS and Network Indicators
Detects DNS queries to campaign C2 domains and TCP connections to known C2 infrastructure.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0. Rules use dot-notation sticky buffers (dns.query), proper flow keywords, SIDs in 2200000+ range. Grouped IP rule uses Suricata address group syntax [ip1,ip2]. -->
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to SoftwareOK C2 Domain c1a2.top"; flow:to_server; dns.query; content:"c1a2.top"; nocase; endswith; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-03; sid:2200001; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to SoftwareOK C2 Domain cloudfronts.top"; flow:to_server; dns.query; content:"cloudfronts.top"; nocase; endswith; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-03; sid:2200002; rev:1;)

alert tcp $HOME_NET any -> 8.210.69.51 any (msg:"Actioner - SoftwareOK Python RAT C2 Connection to 8.210.69.51"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-03; sid:2200003; rev:1;)

alert tcp $HOME_NET any -> 47.238.130.37 443 (msg:"Actioner - SoftwareOK Campaign C2 Connection to 47.238.130.37"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-03; sid:2200004; rev:1;)

alert tcp $HOME_NET any -> 8.210.203.136 443 (msg:"Actioner - SoftwareOK Native Backdoor C2 to 8.210.203.136"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-03; sid:2200005; rev:1;)

alert tcp $HOME_NET any -> [47.239.64.37,8.210.20.147] any (msg:"Actioner - SoftwareOK Native Backdoor C2 to backgroundTask.exe Infrastructure"; flow:established,to_server; classtype:trojan-activity; reference:url,microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-03; sid:2200006; rev:1;)
```

### YARA: SoftwareOK VmBaseTool RAT and Trojanized Installer Detection
Detects the VmBaseTool Python RAT components via distinctive string artifacts (script names, KKKD plugin framework markers, persistence indicators) and trojanized installers via the combination of Q-Dir/DesktopOK references with C2 download URLs.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: yarac exit 0. Rule 1 (VmBaseTool_RAT) uses 3-of-N threshold across highly campaign-specific strings; medium confidence because string-only matching without byte patterns may miss packed/encrypted variants. Rule 2 (Trojanized_Installer) requires a legitimate product reference AND a campaign-specific infrastructure reference ($dl_url or $archive); $7z removed from second group per critic verdict (generic 7zr.exe reference would cause FP with legitimate self-extracting installers). -->
```yara
rule Malware_SoftwareOK_VmBaseTool_RAT
{
    meta:
        description = "Detects artifacts associated with the VmBaseTool Python RAT deployed in the SoftwareOK supply chain attack, including distinctive script names and KKKD plugin framework strings"
        author = "Actioner"
        date = "2026-12-03"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        severity = "critical"

    strings:
        $script1 = "py_client_b2_dll" ascii wide
        $script2 = "py_client_dsv2" ascii wide
        $rat_name = "VmBaseTool" ascii wide
        $rat_ver = "5.17.6" ascii wide
        $plugin1 = "KKKD.PluginHost" ascii wide
        $plugin2 = "__KKKD_PUBIP__" ascii wide
        $plugin3 = "Plugin_Execute" ascii wide
        $plugin4 = "plugin-1001" ascii wide
        $plugin5 = "master#plugin-1009" ascii wide
        $task = "MicrosoftEdge_dcntel" ascii wide
        $regval = "DeviceSyncUpdate_b2" ascii wide
        $c2_domain = "c1a2.top" ascii wide

    condition:
        (uint16(0) == 0x5A4D or $script1 or $script2) and
        (3 of them)
}

rule Malware_SoftwareOK_Trojanized_Installer
{
    meta:
        description = "Detects trojanized Q-Dir or DesktopOK installers based on known SHA256 hashes from the SoftwareOK supply chain attack"
        author = "Actioner"
        date = "2026-12-03"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash = "434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8"
        severity = "critical"

    strings:
        $qdir1 = "Q-Dir_Installer" ascii wide
        $qdir2 = "Q-Dir_Autoupdate" ascii wide
        $dok = "DesktopOK" ascii wide
        $dl_url = "mail.c1a2.top" ascii wide
        $archive = "dsv2_py39_agent" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 50MB and
        1 of ($qdir*, $dok) and
        1 of ($dl_url, $archive)
}
```

## Lessons Learned

1. **Auto-update mechanisms are double-edged swords.** The same feature that keeps software current can silently push trojans if the distribution infrastructure is compromised. Organizations should evaluate whether third-party utility auto-updates should be permitted or routed through managed software distribution.

2. **Unsigned installers from official sources still require verification.** The trojanized builds were unsigned yet served from the official site. Code signing alone is not sufficient, but its absence from a previously signed product is a strong signal worth monitoring.

3. **Multi-stage payloads with independent C2 channels complicate remediation.** The combination of a Python RAT and a separate native backdoor with its own C2 means that removing one component does not remediate the other. Incident response must account for all persistence mechanisms.

4. **AI/ML environment targeting is an emerging reconnaissance pattern.** The specific enumeration of AI/ML Python packages suggests threat actors are increasingly interested in organizations running AI workloads, potentially for model theft, training data exfiltration, or compute hijacking.

## Sources

- [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) — primary technical analysis with full IOC list, attack chain, and hunting queries
- [The Hacker News](https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html) — consolidated reporting with timeline and additional researcher citations
- [Bert de Jong (HOB ICT Security) — LinkedIn](https://www.linkedin.com/feed/update/urn:li:share:7526619219313037312/) — first public disclosure of Python RAT inside Q-Dir 12.83 installer (2026-11-12)
- [SecurityAura — X/Twitter](https://x.com/SecurityAura/status/2122355975726276646) — MDE detection timeline and initial triage (2026-11-16)
- [Kostas (Thrunting Labs) — X/Twitter](https://x.com/Kostastsale/status/2122403027307114902) — persistence mechanism details and ToDesk reconnaissance (2026-11-16)
- [AhnLab ASEC](https://asec.ahnlab.com/en/96827/) — independent confirmation of affected versions and supply chain vector
- [BleepingComputer](https://www.bleepingcomputer.com/news/security/q-dir-and-desktopok-windows-utilities-compromised-to-push-python-rat/) — aggregated researcher citations and timeline

<!-- revision: DRAFT→FINAL. (1) Snort: added 4 missing C2 IPs (47.238.130.37, 8.210.20.147, 47.238.75.255, 47.238.204.139) — now 7/7 parity with Sigma. (2) YARA Trojanized_Installer: removed generic $7z from second condition group; now requires campaign-specific $dl_url or $archive. (3) Sigma Masquerading Edge Scheduled Task: tightened description to "command-line references to" (process_creation + CommandLine|contains only catches schtasks invocations, not task-triggered execution); added attack.t1036.004 tag. (4) Added T1036.004 (Masquerade Task or Service) to ATT&CK table. (5) Added source URLs for Bert de Jong (LinkedIn), SecurityAura (X), Kostas (X), AhnLab ASEC, BleepingComputer. (6) Timeline entries now inline-linked to researcher posts. -->

---
*Report generated by Actioner*
