# Technical Analysis Report: SoftwareOK Supply-Chain Attack (2026-12-05)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-05
Version: 1.1 (FINAL)

## Executive Summary

Tampered installers and auto-updaters for SoftwareOK's Q-Dir (versions 12.83-12.85) and DesktopOK (versions 12.82, 12.85) utilities were distributed through the developer's official download and update channel beginning in early November 2026. The trojanized binaries launch the legitimate application as cover while silently deploying a Python 3.9 runtime and a Python-based remote access trojan (RAT) self-identified as "VmBaseTool 5.17.6," which Microsoft tracks as the DeviceSync family. On some devices, the operators subsequently deployed native Windows backdoors ("winhost.exe," "backgroundTask.exe") with plugin-based architectures. The campaign is unattributed but code-level analysis revealed Chinese-language comments. Microsoft published its primary technical analysis on December 2, 2026.

The RAT communicates via WebSocket (ws://) on TCP 9876 with AES-GCM application-layer encryption, supports shell execution, Python code execution, file operations, screenshots, and relay/proxy capabilities. The native backdoors use custom TCP protocols on ports 443, 7006, and 7007 with in-memory plugin execution via named pipes. Persistence is achieved through a registry Run key and a scheduled task masquerading as Microsoft Edge telemetry.

## Background: SoftwareOK Utilities

SoftwareOK is a small German software developer known for free Windows utilities, most notably Q-Dir (a quad-pane file manager) and DesktopOK (a desktop icon layout saver). These tools are widely used in enterprise environments, often deployed via package managers (e.g., Chocolatey, winget) or placed in shared network folders. The utilities are lightweight, frequently updated, and trusted -- making them an attractive supply-chain target.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| Early Nov 2026 | Trojanized Q-Dir and DesktopOK installers appear on SoftwareOK's official download channel |
| 2026-11-09 | Microsoft Defender for Endpoint flags Q-Dir binaries; Microsoft investigation begins |
| 2026-11-11 | Suspected hands-on-keyboard reconnaissance observed: network adapter enumeration, tasklist checks for ToDesk |
| 2026-11-12 | Bert de Jong (HOB ICT Security) publicly discloses the Python RAT in Q-Dir 12.83 installer |
| 2026-11-16 | SecurityAura publishes MDE detection findings; Kostas details persistence mechanisms |
| 2026-11-27 | The Hacker News publishes coverage |
| 2026-12-02 | Microsoft publishes full technical analysis |

## Root Cause: Supply-Chain Compromise of Official Distribution Channel

Attackers replaced legitimate SoftwareOK installers with trojanized versions on the official download and update infrastructure. The exact mechanism of the upstream compromise remains unconfirmed. The trojanized installers are unsigned and approximately twice the size of the legitimate binaries. Both direct downloads and in-application auto-updates served the malicious files. The compromise affected Q-Dir versions 12.83.0.0 through 12.85.0.0 and DesktopOK versions 12.82.0.0 and 12.85.0.0.

## Technical Analysis of the Malicious Payload

### 1. Trojanized Installer (Initial Access & Execution)

The trojanized installer (e.g., `Q-Dir_Installer_x64.exe`, `Q-Dir_Autoupdate.exe`) runs the legitimate utility as cover. Simultaneously, a setup component retrieves `7zr.exe` (a legitimate 7-Zip command-line tool) and `dsv2_py39_agent.7z` (the RAT archive) from `hxxps://mail[.]c1a2[.]top/dl/`. The archive contains a full Python 3.9 64-bit runtime and RAT scripts (`py_client_b2_dll.py`, `py_client_dsv2.py`).

The payload is extracted to `C:\ProgramData\Microsoft\DeviceSync\b2`, which also hosts the py39 runtime. Execution starts via `python.exe py_client_b2_dll.py` or `pythonw.exe py_client_dsv2.py` (windowless).

### 2. Python RAT -- VmBaseTool 5.17.6 (DeviceSync)

The RAT registers the device with the C2 server, reporting OS version, account and computer names, local IP, and interpreter details. It then accepts commands over a WebSocket connection (ws://) on TCP port 9876 to `8[.]210[.]69[.]51`, using AES-GCM encryption for message payloads. A registration token is returned for authenticated session continuity.

**Capabilities:**
- Shell execution (`terminal.exec`)
- Python code execution (`plugin.exec`)
- File browsing, reading, writing, and deletion
- Chunked file transfer and URL-based download
- JPEG screenshot capture (`screen.shot`)
- TCP/UDP relay to operator-chosen hosts
- MinIO object-storage transfers
- Security product inventory (checks for AhnLab, CrowdStrike, SentinelOne, and others)

**Discovery activity observed:**
- `cmd.exe` running `ver`, `whoami /groups`, `ipconfig /all`
- PowerShell scanning Python `site-packages` for AI/ML libraries (ollama, vllm, langchain, llama_index, mlflow)
- Process-list check for ToDesk remote access software

### 3. Native Backdoors (Second Stage)

After the Python RAT establishes a foothold, PowerShell launches native backdoors:

- **winhost.exe** (`C:\Temp\winhost.exe`) -- connects to `8[.]210[.]203[.]136:443`
- **backgroundTask.exe** (`C:\Users\Public\backgroundTask.exe`) -- connects to `47[.]239[.]64[.]37:7006/7007` and `8[.]210[.]20[.]147:443`
- **backgroundTaskHost.exe** (`C:\Users\Public\backgroundTaskHost.exe`) -- associated with the above

Both native backdoors resolve Windows APIs at runtime, copy an embedded buffer into executable memory, and run it in a thread. They use a plugin-based architecture where the main process holds the C2 connection and plugins execute in child processes (`KKKD.PluginHost.*`) communicating via named pipes.

**Observed plugins:**
- `plugin-1001`: Uses `cmd.exe`, `curl.exe`, and `nslookup.exe` to discover the public IPv4 address (marker string: `__KKKD_PUBIP__`)
- `plugin-1009`: Worker/named-pipe management activity

Plugin workers are spawned with arguments `--plugin-host` and `--pipe`, and use group identifiers like `master#plugin-1009`.

### 4. C2 Infrastructure

| Role | Indicator | Protocol/Port |
|------|-----------|---------------|
| Staging/download | mail[.]c1a2[.]top | HTTPS |
| Python RAT C2 | 8[.]210[.]69[.]51 | TCP 9876 (WebSocket, AES-GCM), also 9092 |
| Campaign C2 | 47[.]238[.]130[.]37 | TCP 443 |
| winhost.exe C2 | 8[.]210[.]203[.]136 | TCP 443 |
| backgroundTask.exe C2 | 47[.]239[.]64[.]37 | TCP 7006, 7007 |
| backgroundTask.exe C2 | 8[.]210[.]20[.]147 | TCP 443 |
| Associated infrastructure | 47[.]238[.]75[.]255 | -- |
| Associated infrastructure | 47[.]238[.]204[.]139 | -- |
| Associated domain | cloudfronts[.]top | -- |

The Python RAT also binds a local health-check listener on `127.0.0.1:3660`.

### 5. Persistence

- **Registry Run Key:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` with value name `DeviceSyncUpdate_b2`, launching the Python interpreter
- **Scheduled Task:** `\UPnp\MicrosoftEdge_dcntel`, relaunching the Python interpreter

Both persist across sign-in and are not removed by uninstalling or reinstalling the Q-Dir/DesktopOK utilities.

### 6. Anti-Forensics / Evasion Techniques

- Hidden console windows via `pythonw.exe` and window-suppression flags
- File names masquerading as system processes (winhost.exe, backgroundTask.exe, backgroundTaskHost.exe)
- Persistence naming mimicking legitimate software (UPnp, MicrosoftEdge)
- In-memory execution of native payloads and plugin code
- Named-pipe IPC between parent and plugin workers
- Termination of older agent instances during upgrades
- Legitimate utility execution as cover for the trojanized installer

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1[.]2[.]3[.]4`)

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| Q-Dir | 12.83.0.0, 12.84.0.0, 12.85.0.0 | Trojanized installer/updater deploying Python RAT |
| DesktopOK | 12.82.0.0, 12.85.0.0 | Trojanized installer deploying Python RAT |

### File System

| Platform | Path / File | Hash (SHA-256) | Description |
|----------|-------------|----------------|-------------|
| Windows | Trojanized Q-Dir installers | 434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8 | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | 8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48 | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | 7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | 1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0 | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422 | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | 551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | 7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48 | Trojanized Q-Dir |
| Windows | Trojanized Q-Dir installers | b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84 | Trojanized Q-Dir |
| Windows | Trojanized DesktopOK installers | ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3 | Trojanized DesktopOK |
| Windows | Trojanized DesktopOK installers | c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90 | Trojanized DesktopOK |
| Windows | Trojanized DesktopOK installers | f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec | Trojanized DesktopOK |
| Windows | Trojanized DesktopOK installers | 8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04 | Trojanized DesktopOK |
| Windows | Trojanized DesktopOK installers | 5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a | Trojanized DesktopOK |
| Windows | Trojanized DesktopOK installers | bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99 | Trojanized DesktopOK |
| Windows | Trojanized DesktopOK installers | 393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83 | Trojanized DesktopOK |
| Windows | Trojanized DesktopOK installers | ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2 | Trojanized DesktopOK |
| Windows | C:\ProgramData\Microsoft\DeviceSync\b2\ | -- | RAT extraction root with py39 runtime |
| Windows | py_client_b2_dll.py | 2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c | VmBaseTool Python RAT agent |
| Windows | C:\Temp\winhost.exe | 288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c | Native backdoor |
| Windows | C:\Users\Public\backgroundTask.exe | be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44 | Native backdoor |
| Windows | C:\Users\Public\backgroundTaskHost.exe | 7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c | Native backdoor helper |
| Windows | dsv2 runtime installer | 1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d | Python runtime installer |
| Windows | dsv2 console installer | b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924 | Console installer component |
| Windows | b2 agent archive | ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6 | RAT archive |
| Windows | dsv2 agent archive | 2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55 | RAT archive |
| Windows | KKKD worker (winhost) | efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1 | Backdoor plugin worker |
| Windows | KKKD worker (backgroundTask) | 4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535 | Backdoor plugin worker |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | mail[.]c1a2[.]top | Staging/download server |
| Domain | c1a2[.]top | Parent domain of staging infrastructure |
| Domain | cloudfronts[.]top | Associated domain |
| IP | 8[.]210[.]69[.]51:9876 | Python RAT C2 (WebSocket) |
| IP | 8[.]210[.]69[.]51:9092 | Python RAT C2 (alternate port) |
| IP | 47[.]238[.]130[.]37:443 | Campaign C2 |
| IP | 8[.]210[.]203[.]136:443 | winhost.exe C2 |
| IP | 47[.]239[.]64[.]37:7006 | backgroundTask.exe C2 |
| IP | 47[.]239[.]64[.]37:7007 | backgroundTask.exe C2 |
| IP | 8[.]210[.]20[.]147:443 | backgroundTask.exe C2 |
| IP | 47[.]238[.]75[.]255 | Associated RAT infrastructure |
| IP | 47[.]238[.]204[.]139 | Associated RAT infrastructure |
| URL | hxxps://mail[.]c1a2[.]top/dl/7zr[.]exe | 7-Zip download |
| URL | hxxps://mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z | RAT archive download |

### Behavioral

- Python interpreter (`python.exe`/`pythonw.exe`) executing from `C:\ProgramData\Microsoft\DeviceSync\b2\py39\`
- Child processes spawned with names matching `KKKD.PluginHost.*` with `--plugin-host` and `--pipe` arguments
- PowerShell commands searching Python site-packages for AI/ML libraries
- Process discovery for ToDesk remote access software
- Registry Run key `DeviceSyncUpdate_b2` pointing to the py39 interpreter
- Scheduled task `\UPnp\MicrosoftEdge_dcntel` launching the py39 interpreter

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Trojanized Q-Dir and DesktopOK distributed via official download/update channel |
| T1059.006 | Command and Scripting Interpreter: Python | Python RAT (VmBaseTool) executed via bundled Python 3.9 runtime |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell used for AI/ML package discovery and native backdoor launch |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | cmd.exe running ver, whoami, ipconfig for initial discovery |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | HKCU Run key DeviceSyncUpdate_b2 for persistence |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Task \UPnp\MicrosoftEdge_dcntel for persistence |
| T1518 | Software Discovery | PowerShell inventory of AI/ML Python packages; security product enumeration |
| T1057 | Process Discovery | Process list check for ToDesk and security products |
| T1071.001 | Application Layer Protocol: Web Protocols | WebSocket-based C2 on TCP 9876 |
| T1105 | Ingress Tool Transfer | Download of 7zr.exe and RAT archive from staging server |
| T1559 | Inter-Process Communication | Named-pipe IPC between native backdoor parent and plugin workers |
| T1036 | Masquerading | File/task names mimicking legitimate Windows components |
| T1055 | Process Injection | In-memory execution of embedded buffers in native backdoors |

## Impact Assessment

The compromise affects organizations that downloaded or updated Q-Dir or DesktopOK during the active period. The trojanized installers were also distributed through automated package managers and could have propagated via shared network folders, synced drives, and code repositories containing portable copies. Uninstalling the utilities does not remove the malware -- the Python RAT, its runtime, and both persistence mechanisms remain active. The operators demonstrated interest in AI/ML development environments, suggesting potential intellectual property targeting. The native backdoor's plugin architecture indicates capability for extended operations beyond initial reconnaissance.

## Detection & Remediation

### Immediate Detection

- Check for the existence of `C:\ProgramData\Microsoft\DeviceSync\b2\` directory
- Query registry for `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DeviceSyncUpdate_b2`
- Check scheduled tasks for `\UPnp\MicrosoftEdge_dcntel`
- Search for processes running from the `DeviceSync\b2\py39` path
- Check for `winhost.exe` in `C:\Temp\` and `backgroundTask.exe`/`backgroundTaskHost.exe` in `C:\Users\Public\`
- Verify SHA-256 hashes of installed Q-Dir/DesktopOK binaries against the IOC list above

### Remediation

1. **Isolate** affected devices from the network immediately
2. **Remove** the RAT extraction directory (`C:\ProgramData\Microsoft\DeviceSync\b2\`)
3. **Delete** the registry Run key `DeviceSyncUpdate_b2`
4. **Remove** the scheduled task `\UPnp\MicrosoftEdge_dcntel`
5. **Check separately** for native backdoors (`winhost.exe`, `backgroundTask.exe`, `backgroundTaskHost.exe`) and remove them
6. **Withdraw** affected Q-Dir/DesktopOK packages from deployment systems (package managers, network shares)
7. **Rotate credentials** for any accounts that were active on compromised devices
8. **Rebuild from trusted image** where integrity cannot be confirmed

### Long-Term Hardening

- Implement binary allowlisting or code-signing verification for utility software
- Monitor package manager deployments for hash changes in known-good packages
- Restrict execution of Python interpreters from non-standard paths (e.g., ProgramData)
- Monitor for unexpected Run key and scheduled task creation

## Detection Rules

These detections target the SoftwareOK supply-chain attack's distinctive artifacts: the DeviceSync path used by the Python RAT, the KKKD plugin architecture of the native backdoors, specific C2 infrastructure, and the unique persistence mechanisms. All rules are PoC/advisory-specific (strict altitude); compiles-status and confidence are verified per rule.

### Sigma: Python Execution from DeviceSync Path
Detects Python interpreter execution from the RAT's distinctive extraction path under ProgramData\Microsoft\DeviceSync.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by proxy (MITRE ATT&CK data 403); sigma convert splunk 0, log_scale 0 — both portable. Path is attacker-created, no legitimate overlap expected. -->
```yaml
title: SoftwareOK Supply Chain - Python Execution from DeviceSync Path
id: 7a3e1f4c-9b2d-4e5a-8c6f-1d0e3b5a7c9f
status: experimental
description: >
    Detects execution of Python interpreter from the DeviceSync extraction path
    used by the VmBaseTool RAT deployed via trojanized SoftwareOK installers.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
    - https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html
author: Actioner
date: 2026/12/05
tags:
    - attack.t1059.006
    - attack.t1195.002
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|contains: '\Microsoft\DeviceSync\b2\py39\'
        Image|endswith:
            - '\python.exe'
            - '\pythonw.exe'
    condition: selection
falsepositives:
    - Unlikely - this is a highly specific attacker-created path
level: critical
```

### Sigma: KKKD PluginHost Process Spawning
Detects the native backdoor's distinctive plugin worker process names and arguments.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by proxy; sigma convert splunk 0, log_scale 0. KKKD.PluginHost is unique to this campaign with no known benign usage. OR logic covers image name or arg pattern independently. -->
```yaml
title: SoftwareOK Supply Chain - KKKD PluginHost Process
id: 2b8d4e6a-1c3f-5d7b-9e0a-4f2c6d8b0e1a
status: experimental
description: >
    Detects spawning of KKKD.PluginHost worker processes used by the native
    backdoor deployed in the SoftwareOK supply-chain attack.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/05
tags:
    - attack.t1559
    - attack.t1055
logsource:
    category: process_creation
    product: windows
detection:
    selection_name:
        Image|contains: 'KKKD.PluginHost'
    selection_args:
        CommandLine|contains|all:
            - '--plugin-host'
            - '--pipe'
    condition: selection_name or selection_args
falsepositives:
    - No known legitimate use of KKKD.PluginHost naming
level: critical
```

### Sigma: DeviceSyncUpdate Registry Persistence
Detects creation of the DeviceSyncUpdate_b2 Run key used for RAT persistence.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by proxy; sigma convert splunk 0, log_scale 0. Value name DeviceSyncUpdate_b2 is campaign-specific. Requires Sysmon EID 13 or equivalent registry monitoring. -->
```yaml
title: SoftwareOK Supply Chain - DeviceSyncUpdate Registry Persistence
id: 3c9e5f7b-2d4a-6e8c-0f1b-5a3d7c9e1b2f
status: experimental
description: >
    Detects the creation of the DeviceSyncUpdate_b2 registry Run key used by
    the VmBaseTool RAT for persistence across sign-in.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/05
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|contains: '\CurrentVersion\Run\DeviceSyncUpdate_b2'
    condition: selection
falsepositives:
    - No known legitimate software uses this value name
level: critical
```

### Sigma: MicrosoftEdge_dcntel Scheduled Task
Detects creation of the masquerading scheduled task used for RAT persistence.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by proxy; sigma convert splunk 0, log_scale 0. Task name MicrosoftEdge_dcntel is campaign-specific. Requires process_creation logging of schtasks.exe invocations. -->
```yaml
title: SoftwareOK Supply Chain - Masquerading Scheduled Task Persistence
id: 4d0f6a8c-3e5b-7f9d-1a2c-6b4e8d0f2c3a
status: experimental
description: >
    Detects the creation of the UPnp\MicrosoftEdge_dcntel scheduled task used
    by the VmBaseTool RAT for persistence, masquerading as Microsoft Edge telemetry.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/05
tags:
    - attack.t1053.005
    - attack.t1036
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains|all:
            - 'schtasks'
            - 'MicrosoftEdge_dcntel'
    condition: selection
falsepositives:
    - No known legitimate use of this exact task name pattern
level: high
```

### Sigma: Connection to SoftwareOK Campaign C2 Infrastructure
Detects outbound connections to confirmed campaign C2 IPs on their observed ports. Alibaba Cloud shared-hosting IPs -- pair with host-side indicators for triage.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check blocked by proxy; sigma convert splunk 0, log_scale 0. 5 confirmed C2 IPs with per-IP port filtering from Microsoft IOC table. Dropped 47.238.75.255 and 47.238.204.139 (associated infrastructure with no confirmed port/protocol). Alibaba Cloud shared hosting means FP on IP+port still possible — recommend correlation with DeviceSync path or KKKD process detections. Requires Sysmon EID 3 or equivalent. -->
<!-- revision: critic FIX — added DestinationPort per IP (9876/9092 for RAT, 443 for winhost/campaign/bgtask2, 7006/7007 for bgtask1). Dropped 2 associated-infra IPs with no confirmed port. Renamed title. Downgraded confidence high→medium per shared-hosting FP risk. -->
```yaml
title: SoftwareOK Supply Chain - Connection to Campaign C2 Infrastructure
id: 5e1a7b9d-4f6c-8a0e-2b3d-7c5f9e1a3d4b
status: experimental
description: >
    Detects outbound network connections to confirmed SoftwareOK campaign C2 IPs
    on their observed ports. Covers the Python RAT WebSocket C2, native backdoor
    C2, and campaign infrastructure.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/05
tags:
    - attack.t1071.001
logsource:
    category: network_connection
    product: windows
detection:
    selection_rat_c2:
        DestinationIp: '8.210.69.51'
        DestinationPort:
            - 9876
            - 9092
        Initiated: 'true'
    selection_campaign_c2:
        DestinationIp: '47.238.130.37'
        DestinationPort: 443
        Initiated: 'true'
    selection_winhost_c2:
        DestinationIp: '8.210.203.136'
        DestinationPort: 443
        Initiated: 'true'
    selection_bgtask_c2_1:
        DestinationIp: '47.239.64.37'
        DestinationPort:
            - 7006
            - 7007
        Initiated: 'true'
    selection_bgtask_c2_2:
        DestinationIp: '8.210.20.147'
        DestinationPort: 443
        Initiated: 'true'
    condition: 1 of selection_*
falsepositives:
    - Legitimate traffic to these Alibaba Cloud IPs on the specified ports (verify with host-side context)
level: high
```

### Snort: DNS Query for SoftwareOK RAT Staging Domain
Detects DNS queries for the c1a2.top domain used to deliver the RAT payload.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -c snort.conf -T (via include) exit 0. Snort 2.9. DNS label-length-encoded content match: |04|c1a2|03|top|00| matches any subdomain of c1a2.top in DNS wire format. -->
```snort
alert udp $HOME_NET any -> any 53 (msg:"Actioner - DNS Query for SoftwareOK RAT Staging Domain c1a2.top"; content:"|04|c1a2|03|top|00|"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; sid:2100010; rev:1;)
```

### Suricata: DNS Query for SoftwareOK RAT Staging Domain
Detects DNS resolution of the c1a2.top domain used for RAT payload delivery.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T -S exit 0. Suricata 7.0.3. dns.query sticky buffer matches c1a2.top and all subdomains. -->
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query for SoftwareOK RAT Staging Domain c1a2.top"; dns.query; content:"c1a2.top"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-05; sid:2200010; rev:1;)
```

### Suricata: DNS Query for Cloudfronts Associated Domain
Detects DNS queries for the cloudfronts.top domain associated with this campaign.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: suricata -T -S exit 0. cloudfronts.top listed as "associated" in Microsoft IOC table, not observed as active C2 — confidence medium. -->
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query for SoftwareOK Associated Domain cloudfronts.top"; dns.query; content:"cloudfronts.top"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-05; sid:2200011; rev:1;)
```

### YARA: VmBaseTool Python RAT Strings
Detects files containing distinctive string combinations from the VmBaseTool/DeviceSync Python RAT.
**Status:** compile ✅ compiles · confidence: high · sample: constructed
<!-- audit: yarac exit 0. yara fired on constructed pos (strings from published analysis, not actual malware sample: VmBaseTool, terminal.exec, plugin.exec, screen.shot, DeviceSyncUpdate_b2, etc.), quiet on neg. 3-of-9 threshold balances coverage vs FP; strings are campaign-unique. -->
<!-- revision: critic FIX — changed "sample: fired" to "sample: constructed"; testing used constructed file from published strings, not actual malware sample. Rule logic unchanged. -->
```yara
rule Supply_Chain_SoftwareOK_VmBaseTool_RAT
{
    meta:
        description = "Detects VmBaseTool/DeviceSync Python RAT strings from the SoftwareOK supply-chain attack"
        author = "Actioner"
        date = "2026-12-05"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash = "2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c"
        severity = "critical"

    strings:
        $s1 = "VmBaseTool" ascii wide
        $s2 = "py_client_b2_dll" ascii
        $s3 = "py_client_dsv2" ascii
        $s4 = "terminal.exec" ascii
        $s5 = "plugin.exec" ascii
        $s6 = "screen.shot" ascii
        $s7 = "DeviceSyncUpdate_b2" ascii wide
        $s8 = "MicrosoftEdge_dcntel" ascii wide
        $s9 = "dsv2_py39_agent" ascii

    condition:
        3 of them
}
```

### YARA: KKKD Native Backdoor Strings
Detects files containing distinctive strings from the KKKD native backdoor plugin system.
**Status:** compile ✅ compiles · confidence: high · sample: constructed
<!-- audit: yarac exit 0. yara fired on constructed pos (MZ header + source-published strings: KKKD.PluginHost, __KKKD_PUBIP__, Plugin_Execute), quiet on neg. PE gate + 2-of-5 threshold; strings are campaign-unique with no known benign overlap. -->
```yara
rule Supply_Chain_SoftwareOK_KKKD_Backdoor
{
    meta:
        description = "Detects KKKD native backdoor plugin system strings from the SoftwareOK supply-chain attack"
        author = "Actioner"
        date = "2026-12-05"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash = "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c"
        severity = "critical"

    strings:
        $s1 = "KKKD.PluginHost" ascii wide
        $s2 = "__KKKD_PUBIP__" ascii wide
        $s3 = "Plugin_Execute" ascii wide
        $s4 = "--plugin-host" ascii
        $s5 = "master#plugin-" ascii

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
```

## Lessons Learned

This incident demonstrates the persistent risk of supply-chain compromise through small, trusted utility software. SoftwareOK's tools occupy a blind spot in many security programs: they are too small to warrant rigorous vendor security assessments, yet they run with full user privileges and are often deployed broadly across enterprises via package managers. The attackers' interest in AI/ML development environments (scanning for ollama, langchain, etc.) signals an evolving targeting focus on organizations building AI capabilities. Defenders should verify binary hashes -- not just version numbers -- for utility software, restrict Python interpreter execution from non-standard paths, and monitor for persistence mechanisms that mimic legitimate software names.

## Sources

- [Microsoft Security Blog: Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) -- primary technical analysis with full IOC list, attack chain, and detection guidance
- [The Hacker News: Hackers Trojanize Official Q-Dir and DesktopOK Downloads](https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html) -- reporting with timeline, affected versions, and researcher attribution
- [SOCPrime: SoftwareOK Supply Chain Attack Delivers Python RAT](https://socprime.com/active-threats/softwareok-supply-chain-attack-delivers-endpoint-malware/) -- detection-focused coverage
- [SecurityOnline: SoftwareOK Supply Chain Attack Drops Python RAT](https://securityonline.info/softwareok-supply-chain-attack-python-rat/) -- additional coverage

---
*Report generated by Actioner*
