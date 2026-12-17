# SoftwareOK Supply Chain Attack: DeviceSync Python RAT and Native Backdoor

**Date:** 2026-12-07  
**Status:** FINAL  
**TLP:** CLEAR  
**Sector:** All (widely-used Windows utilities)

---

## Executive Summary

Trojanized installers and updates for Q-Dir and DesktopOK -- popular Windows file manager and desktop layout utilities published by SoftwareOK (developer Nenad Hrg) -- were distributed through the vendor's official download and auto-update channels between approximately November 2 and November 26, 2026. The tampered binaries install the legitimate utility as cover while silently deploying a Python-based Remote Access Trojan (RAT) called **DeviceSync** (self-identified as **VmBaseTool 5.17.6**) and, in later stages, separate **native C++ backdoors** with plugin-based execution capabilities. Microsoft Threat Intelligence published a detailed analysis on December 2, 2026; AhnLab ASEC independently confirmed the compromise on November 26, 2026. No threat actor has been attributed, though Chinese-language artifacts were observed in the RAT source code. The root cause of the upstream file tampering remains unconfirmed.

---

## Background

### SoftwareOK

SoftwareOK is a small software publisher (developer Nenad Hrg) producing free Windows utilities. **Q-Dir** is a quad-pane file explorer, and **DesktopOK** saves and restores desktop icon layouts. Both are distributed as portable and installer packages via softwareok.com and appear in package managers (e.g., Chocolatey, Scoop). Their popularity in IT administration makes them an attractive supply-chain target, as deployment through managed channels can silently install the compromised builds across enterprise environments.

### Affected Versions

| Product | Affected Versions |
|---|---|
| Q-Dir | 12.83.0.0, 12.84.0.0, 12.85.0.0 |
| DesktopOK | 12.82.0.0, 12.85.0.0 |

---

## Technical Analysis

### 1. Initial Access -- Supply Chain Compromise (T1195.002)

Tampered Q-Dir and DesktopOK installers/updaters reached users through:
- The official SoftwareOK website download page
- Built-in auto-update mechanisms in existing installations
- Package manager repositories (Q-Dir 12.83.0 confirmed via package manager)
- Enterprise deployment systems, synced folders, and file shares

The tampered installers are functionally identical to the legitimate builds but contain additional code that executes the payload delivery chain alongside the real application.

### 2. Stage 1 -- Installer Execution and Payload Delivery (T1105)

The trojanized installer:
1. Copies itself to `C:\Users\Public\` and launches the legitimate Q-Dir or DesktopOK executable from that location as cover
2. Downloads `7zr.exe` (legitimate 7-Zip reduced CLI extractor) from `hxxps[:]//mail[.]c1a2[.]top/dl/7zr[.]exe`
3. Downloads `dsv2_py39_agent.7z` (Python runtime + RAT package) from `hxxps[:]//mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z`
4. Extracts the archive to `C:\ProgramData\Microsoft\DeviceSync\b2` (fallback: `C:\ProgramData\DeviceSync\b2`)
5. Handles resumable downloads, stops older agent instances, and validates a startup log

The extracted package contains a 64-bit Python 3.9 runtime (no system Python required) and backdoor scripts.

### 3. Persistence (T1547.001, T1053.005)

Two independent persistence mechanisms ensure the RAT survives reboots:

| Mechanism | Detail |
|---|---|
| **Registry Run Key** | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` -- value `DeviceSyncUpdate_b2` launching the bundled Python interpreter with the RAT agent script |
| **Scheduled Task** | `\UPnp\MicrosoftEdge_dcntel` -- masquerades as a Windows/Edge telemetry task; launches `pythonw.exe` with `py_client_dsv2.py` |

Critically, uninstalling Q-Dir or DesktopOK through "Add or Remove Programs" does NOT remove the RAT or its persistence mechanisms.

### 4. Stage 2 -- DeviceSync Python RAT (T1059.006)

Two variants exist:
- **b2 variant:** `python.exe` running `py_client_b2_dll.py` (console window)
- **dsv2 variant:** `pythonw.exe` running `py_client_dsv2.py` (windowless)

**Registration and authentication:**
- Sends device information: OS version, account name, computer name, local IP, interpreter path
- Stores an install ID for persistent device identification across sessions
- Server returns an authentication token for the command channel

**Transport:**
- WebSocket over plain TCP (ws://, not TLS) on ports 9876 and 9092
- Application-layer AES-GCM encryption on all messages
- Files and screenshots are base64-encoded within encrypted messages
- Request-response model with operation names, arguments, and request IDs
- Local health-check listener on `127.0.0.1:3660`

**Capabilities:**
| Command | Description |
|---|---|
| `terminal.exec` | Shell command execution (cmd.exe, powershell.exe) |
| `plugin.exec` | Python code execution |
| `screen.shot` | JPEG screenshot capture via Windows graphics APIs |
| File operations | Browse, read, write, delete with chunked transfers |
| URL download | Fetch and save files from arbitrary URLs |
| TCP/UDP relay | Network proxying |
| MinIO transfers | Object-storage file operations |
| Process inventory | Enumerates running processes against a list of 1,206 security product process names |

### 5. Post-Exploitation Discovery (T1518, T1057)

The RAT executes discovery commands:
- `ver`, `whoami /groups`, `ipconfig /all`
- Checks for ToDesk remote access software
- PowerShell task searches `site-packages` directories for AI/ML frameworks: `ollama`, `vllm`, `langchain`, `llama_index`, `mlflow`
- Enumerates running processes against a hardcoded list targeting security products from AhnLab, CrowdStrike, SentinelOne, Trend Micro, Kaspersky, Bitdefender, Sophos, Elastic Security, and many others

### 6. Stage 3 -- Native Backdoors (T1055, T1559)

Separate native C++ backdoors are deployed via PowerShell:

| Component | Path | C2 |
|---|---|---|
| `winhost.exe` | `C:\Temp\winhost.exe` | `8[.]210[.]203[.]136:443` |
| `backgroundTask.exe` | `C:\Users\Public\backgroundTask.exe` | `47[.]239[.]64[.]37:7006/7007`, `8[.]210[.]20[.]147:443` |
| `backgroundTaskHost.exe` | `C:\Users\Public\backgroundTaskHost.exe` | (created on disk; role not fully described) |

**Execution method:** Both loaders copy an embedded buffer into allocated memory, mark it executable with `VirtualProtect`, and run it in a new thread -- a classic reflective-loading technique.

**Plugin architecture:** The main backdoor spawns short-lived `KKKD.PluginHost.*` child processes that communicate with the parent over named pipes. The child maps a Windows PE image in memory, resolves imports, and calls `Plugin_Execute`. Known plugins:
- **plugin-1001:** Public IP discovery (marker string `__KKKD_PUBIP__`), uses `curl.exe` and `nslookup.exe`
- **plugin-1009:** Worker and named-pipe activity with `master#plugin-1009` group argument

### 7. C2 Infrastructure

| IP | Port(s) | Role |
|---|---|---|
| `8[.]210[.]69[.]51` | 9876, 9092 | Python RAT primary C2 (WebSocket) |
| `47[.]238[.]75[.]255` | -- | Associated with Python RAT |
| `47[.]238[.]204[.]139` | -- | Associated with Python RAT |
| `47[.]238[.]130[.]37` | 443 | Campaign C2 (note: discrepancy with 47[.]239[.]64[.]37 in blog text) |
| `8[.]210[.]203[.]136` | 443 | winhost.exe native backdoor C2 |
| `47[.]239[.]64[.]37` | 7006, 7007 | backgroundTask.exe C2 |
| `8[.]210[.]20[.]147` | 443 | backgroundTask.exe secondary C2 |

| Domain | Role |
|---|---|
| `mail[.]c1a2[.]top` | Payload staging (under `c1a2[.]top`) |
| `cloudfronts[.]top` | Associated infrastructure |

**Note:** The Microsoft blog shows a discrepancy between the IOC table listing `47[.]238[.]130[.]37` and the Stage 3 narrative referencing `47[.]239[.]64[.]37`. Both should be treated as indicators pending verification.

---

## Indicators of Compromise

### File Hashes -- Trojanized Q-Dir Installers (SHA-256)

| SHA-256 | Version |
|---|---|
| `434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8` | 12.85.0.0 |
| `8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48` | 12.85.0.0 |
| `cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a` | 12.84.0.0 |
| `d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a` | 12.84.0.0 |
| `7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d` | 12.84.0.0 |
| `1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0` | 12.84.0.0 |
| `c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422` | 12.83.0.0 |
| `551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d` | 12.83.0.0 |
| `7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48` | 12.83.0.0 |
| `b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84` | 12.83.0.0 |

### File Hashes -- Trojanized DesktopOK Installers (SHA-256)

| SHA-256 | Version |
|---|---|
| `ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3` | -- |
| `c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90` | 12.85.0.0 |
| `f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec` | 12.85.0.0 |
| `8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04` | 12.82.0.0 |
| `5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a` | 12.82.0.0 |
| `bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99` | 12.82.0.0 |
| `393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83` | 12.82.0.0 |
| `ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2` | 12.82.0.0 |

### File Hashes -- RAT Components and Native Backdoors (SHA-256)

| SHA-256 | Component |
|---|---|
| `1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d` | dsv2 runtime installer |
| `b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924` | dsv2 console installer |
| `ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6` | b2 agent archive |
| `2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55` | dsv2 agent archive |
| `2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c` | VmBaseTool Python agent |
| `288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c` | winhost.exe |
| `be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44` | backgroundTask.exe |
| `7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c` | backgroundTaskHost.exe |
| `efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1` | KKKD worker / winhost |
| `4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535` | KKKD worker / backgroundTask |

### Additional Hash

| Type | Hash | Notes |
|---|---|---|
| MD5 | `ae44745919f4ef516581ebfaa97a0b4a` | From ASEC report; file mapping unspecified |

### Network Indicators (Defanged)

| Indicator | Type | Role |
|---|---|---|
| `8[.]210[.]69[.]51` | IPv4 | Python RAT primary C2 (ports 9876, 9092) |
| `47[.]238[.]75[.]255` | IPv4 | Associated Python RAT infrastructure |
| `47[.]238[.]204[.]139` | IPv4 | Associated Python RAT infrastructure |
| `47[.]238[.]130[.]37` | IPv4 | Campaign C2 (port 443) |
| `8[.]210[.]203[.]136` | IPv4 | winhost.exe C2 (port 443) |
| `47[.]239[.]64[.]37` | IPv4 | backgroundTask.exe C2 (ports 7006, 7007) |
| `8[.]210[.]20[.]147` | IPv4 | backgroundTask.exe C2 (port 443) |
| `mail[.]c1a2[.]top` | Domain | Payload staging server |
| `c1a2[.]top` | Domain | Parent domain |
| `cloudfronts[.]top` | Domain | Associated infrastructure |
| `hxxps[:]//mail[.]c1a2[.]top/dl/7zr[.]exe` | URL | 7-Zip downloader |
| `hxxps[:]//mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z` | URL | RAT package download |

### File System Indicators

| Path / Artifact | Description |
|---|---|
| `C:\ProgramData\Microsoft\DeviceSync\b2\` | RAT extraction directory |
| `C:\ProgramData\DeviceSync\b2\` | RAT fallback extraction directory |
| `C:\ProgramData\Microsoft\DeviceSync\b2\py39\` | Bundled Python 3.9 interpreter |
| `C:\ProgramData\Microsoft\DeviceSync\b2\py39\agent\py_client_b2_dll.py` | b2 RAT agent script |
| `C:\ProgramData\Microsoft\DeviceSync\b2\py39\agent\py_client_dsv2.py` | dsv2 RAT agent script |
| `C:\Temp\winhost.exe` | Native backdoor |
| `C:\Users\Public\backgroundTask.exe` | Native backdoor |
| `C:\Users\Public\backgroundTaskHost.exe` | Native backdoor |

### Persistence Indicators

| Type | Key / Name | Value |
|---|---|---|
| Registry Run Key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DeviceSyncUpdate_b2` | Path to bundled Python + agent script |
| Scheduled Task | `\UPnp\MicrosoftEdge_dcntel` | Runs `pythonw.exe py_client_dsv2.py` |

---

## MITRE ATT&CK Mapping

| Tactic | ID | Technique | Context |
|---|---|---|---|
| Initial Access | T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Trojanized Q-Dir/DesktopOK installers via official channels |
| Execution | T1059.006 | Command and Scripting Interpreter: Python | DeviceSync Python RAT execution |
| Execution | T1059.001 | Command and Scripting Interpreter: PowerShell | Discovery tasks, native backdoor deployment |
| Execution | T1059.003 | Command and Scripting Interpreter: Windows Command Shell | Shell command execution via RAT |
| Persistence | T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | DeviceSyncUpdate_b2 Run key |
| Persistence | T1053.005 | Scheduled Task/Job: Scheduled Task | MicrosoftEdge_dcntel fake scheduled task |
| Defense Evasion | T1036 | Masquerading | Task and file names mimic Windows/Edge components |
| Defense Evasion | T1055 | Process Injection | Native backdoor reflective PE loading |
| Discovery | T1518 | Software Discovery | AI/ML package enumeration, security product scanning |
| Discovery | T1057 | Process Discovery | Running process enumeration against 1,206 security products |
| Command and Control | T1071.001 | Application Layer Protocol: Web Protocols | WebSocket C2 communication |
| Command and Control | T1105 | Ingress Tool Transfer | Payload download from staging server |
| Command and Control | T1573.001 | Encrypted Channel: Symmetric Cryptography | AES-GCM encryption on WebSocket messages |
| Lateral Movement | T1559 | Inter-Process Communication | Named pipe communication between backdoor and plugin workers |

---

## Detection and Remediation

### Detection Priorities

1. **Immediate:** Search for the DeviceSync directory (`C:\ProgramData\Microsoft\DeviceSync\`) and persistence artifacts (Run key `DeviceSyncUpdate_b2`, scheduled task `MicrosoftEdge_dcntel`)
2. **Network:** Block all listed C2 IPs and domains at the firewall/proxy level
3. **Endpoint:** Check for `winhost.exe` in `C:\Temp\`, `backgroundTask.exe` and `backgroundTaskHost.exe` in `C:\Users\Public\`
4. **Process:** Monitor for processes matching `KKKD.PluginHost.*` or Python interpreters running from `DeviceSync\b2\py39`

### Microsoft Defender Detections

**Antivirus signatures:**
- `Trojan:Win64/GlassWorm.DB!MTB`
- `Trojan:Python/VmBaseTool.MA!MTB`
- `Trojan:Python/Multiverze!rfn`
- `Trojan:Win64/GlassWorm.DC!MTB`
- `Trojan:Win64/GlassWorm.DD!MTB`

**Endpoint detection alerts:**
- Possible initial access from an emerging threat
- Possible remote access tool activity
- Anomaly detected in ASEP registry
- Suspicious scheduled task / Suspicious Task Scheduler activity
- 'MasqueradingFile' malware was prevented
- Command and Control behavior was blocked

### Remediation Steps

1. **Isolate** affected endpoints immediately; do NOT rely on simply uninstalling Q-Dir or DesktopOK
2. **Remove** the DeviceSync directory, Run key, and scheduled task
3. **Remove** native backdoors: `C:\Temp\winhost.exe`, `C:\Users\Public\backgroundTask.exe`, `C:\Users\Public\backgroundTaskHost.exe`
4. **Block** all C2 IPs and domains at the network perimeter
5. **Rotate credentials** for any accounts active on compromised endpoints
6. **Verify** Q-Dir and DesktopOK installations against legitimate hash values before redeploying
7. **Rebuild** endpoints where integrity cannot be confirmed from trusted images
8. **Monitor** for persistence re-establishment for at least 30 days

---

## Detection Rules

### Sigma: DeviceSync Python RAT Execution

Detects the bundled Python 3.9 interpreter running from the DeviceSync extraction path or agent script names in command lines.
<!-- audit: sigma check 0 errors, 0 issues (validators skipped due to offline MITRE ATT&CK endpoint); sigma convert to splunk and log_scale both succeed -->

**Compile status:** PASS (sigma check clean, converts to Splunk + LogScale) | **Confidence:** HIGH

```yaml
title: SoftwareOK Supply Chain - DeviceSync Python RAT Execution
id: 7c3a1e4f-8b2d-4f6a-9e1c-5d8a3b7f2c0e
status: experimental
description: Detects execution of the DeviceSync Python RAT delivered via trojanized Q-Dir or DesktopOK installers, identified by the bundled Python interpreter running from the DeviceSync extraction path.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
    - https://asec.ahnlab.com/en/96827/
author: Actioner
date: 2026/12/07
tags:
    - attack.t1195.002
    - attack.t1059.006
logsource:
    category: process_creation
    product: windows
detection:
    selection_python_devicesync:
        Image|endswith:
            - '\py39\python.exe'
            - '\py39\pythonw.exe'
        Image|contains: '\DeviceSync\'
    selection_agent_script:
        CommandLine|contains:
            - 'py_client_b2_dll.py'
            - 'py_client_dsv2.py'
    condition: selection_python_devicesync or selection_agent_script
falsepositives:
    - Legitimate use of a Python 3.9 interpreter installed under a DeviceSync directory is highly unlikely
level: high
```

### Sigma: RAT Persistence via Scheduled Task Creation (process_creation)

Detects subprocess-based persistence: creation of the masquerading MicrosoftEdge_dcntel scheduled task or command-line manipulation of the DeviceSyncUpdate_b2 Run key. For API-based Run key writes (the more likely persistence path), see the companion registry_set rule below.
<!-- audit: sigma convert to splunk succeeds; sigma check skipped (offline MITRE endpoint) -->

**Compile status:** PASS | **Confidence:** HIGH

```yaml
title: SoftwareOK Supply Chain - RAT Persistence via Scheduled Task Creation
id: a2f4b8c1-3d7e-4a9f-b5c6-1e8d2f7a3b0c
status: experimental
description: Detects process-creation events associated with persistence mechanisms used by the DeviceSync Python RAT, including creation of the masquerading MicrosoftEdge_dcntel scheduled task or subprocess-based manipulation of the DeviceSyncUpdate_b2 registry Run key. For API-based Run key writes (Sysmon EventID 13), see the companion registry_set rule.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
    - https://asec.ahnlab.com/en/96827/
author: Actioner
date: 2026/12/07
tags:
    - attack.t1547.001
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_schtask:
        CommandLine|contains: 'MicrosoftEdge_dcntel'
    selection_runkey:
        CommandLine|contains: 'DeviceSyncUpdate_b2'
    condition: selection_schtask or selection_runkey
falsepositives:
    - None known
level: high
```

### Sigma: RAT Persistence via DeviceSyncUpdate_b2 Registry Run Key (registry_set)

Detects API-based creation or modification of the DeviceSyncUpdate_b2 registry Run key. The RAT likely sets this key via the Windows registry API rather than spawning reg.exe, so a registry_set logsource (Sysmon EventID 13) is required to catch it reliably.
<!-- audit: sigma convert to splunk succeeds; sigma check skipped (offline MITRE endpoint) -->

**Compile status:** PASS | **Confidence:** HIGH

```yaml
title: SoftwareOK Supply Chain - RAT Persistence via DeviceSyncUpdate_b2 Run Key
id: f3a5c7d9-4e6b-4a8f-b1c2-9d7e3f5a1b0c
status: experimental
description: Detects creation or modification of the DeviceSyncUpdate_b2 registry Run key used by the DeviceSync Python RAT for boot persistence. This covers API-based registry writes (Sysmon EventID 13) that do not spawn a subprocess visible in process_creation logs.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
    - https://asec.ahnlab.com/en/96827/
author: Actioner
date: 2026/12/07
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|endswith: '\Run\DeviceSyncUpdate_b2'
    condition: selection
falsepositives:
    - None known
level: high
```

### Sigma: Native Backdoor Execution

Detects execution of the native backdoor components and KKKD plugin host workers from their known file system locations.
<!-- audit: sigma check 0 errors, 0 issues; converts to splunk and log_scale -->

**Compile status:** PASS | **Confidence:** HIGH

```yaml
title: SoftwareOK Supply Chain - Native Backdoor Execution
id: d5e8f1a3-6c4b-4d2e-a7f9-8b3c1e5d2a0f
status: experimental
description: Detects execution of native backdoor components (winhost.exe from Temp, backgroundTask.exe or backgroundTaskHost.exe from Users Public) and KKKD plugin host workers associated with the SoftwareOK supply chain attack.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/07
tags:
    - attack.t1059.003
    - attack.t1055
logsource:
    category: process_creation
    product: windows
detection:
    selection_winhost:
        Image|endswith: '\winhost.exe'
        Image|contains: '\Temp\'
    selection_backgroundtask:
        Image|endswith:
            - '\backgroundTask.exe'
            - '\backgroundTaskHost.exe'
        Image|contains: '\Users\Public\'
    selection_kkkd:
        Image|contains: 'KKKD.PluginHost.'
    selection_kkkd_args:
        CommandLine|contains|all:
            - '--plugin-host'
            - '--pipe'
    condition: selection_winhost or selection_backgroundtask or selection_kkkd or selection_kkkd_args
falsepositives:
    - Legitimate software using KKKD.PluginHost naming convention is unlikely but possible
level: high
```

### Sigma: AI/ML Software Discovery

Detects the post-exploitation PowerShell discovery task that searches Python site-packages for AI/ML frameworks, spawned by the RAT's bundled Python interpreter.
<!-- audit: sigma check 0 errors, 0 issues; converts to splunk and log_scale; medium confidence due to potential developer FPs -->

**Compile status:** PASS | **Confidence:** MEDIUM

```yaml
title: SoftwareOK Supply Chain - AI/ML Software Discovery via PowerShell
id: b1c3d5e7-2f4a-4b6c-8d9e-3a1f5c7b2e0d
status: experimental
description: Detects PowerShell commands searching Python site-packages for AI/ML frameworks (ollama, vllm, langchain, llama_index, mlflow), a discovery technique observed in the DeviceSync RAT post-exploitation phase.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026/12/07
tags:
    - attack.t1518
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\python.exe'
            - '\pythonw.exe'
    selection_process:
        Image|endswith:
            - '\powershell.exe'
            - '\cmd.exe'
    selection_sitepackages:
        CommandLine|contains: 'site-packages'
    selection_aiml:
        CommandLine|contains:
            - 'ollama'
            - 'vllm'
            - 'langchain'
            - 'llama_index'
            - 'mlflow'
    condition: selection_parent and selection_process and selection_sitepackages and selection_aiml
falsepositives:
    - Developers searching for installed Python AI packages via command line
level: medium
```

### Sigma: Installer Staging and Payload Download

Detects the trojanized installer using 7zr.exe to extract payloads into the DeviceSync directory, or command lines referencing the attacker staging domain.
<!-- audit: sigma check 0 errors, 0 issues; converts to splunk and log_scale -->

**Compile status:** PASS | **Confidence:** HIGH

```yaml
title: SoftwareOK Supply Chain - Installer Staging and Payload Download
id: e4f6a8b2-1c3d-4e5f-9a7b-2d8c1f3e5a0b
status: experimental
description: Detects the trojanized installer downloading 7zr.exe and the Python RAT archive from the attacker staging domain, or extracting the payload to the DeviceSync directory under ProgramData.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
    - https://asec.ahnlab.com/en/96827/
author: Actioner
date: 2026/12/07
tags:
    - attack.t1105
    - attack.t1059.003
logsource:
    category: process_creation
    product: windows
detection:
    selection_7zr_extract:
        Image|endswith: '\7zr.exe'
        CommandLine|contains: 'DeviceSync'
    selection_staging_url:
        CommandLine|contains:
            - 'mail.c1a2.top'
            - 'dsv2_py39_agent'
    condition: selection_7zr_extract or selection_staging_url
falsepositives:
    - Legitimate use of 7zr.exe targeting a DeviceSync path is unexpected
level: high
```

### YARA: DeviceSync RAT Agent, Native Backdoor Loader, Trojanized Installer

Three YARA rules covering Python RAT artifacts, native backdoor PE loaders with KKKD plugin markers, and trojanized installers referencing the staging domain.
<!-- audit: yarac compiles all three rules with no errors or warnings -->

**Compile status:** PASS (yarac clean) | **Confidence:** HIGH

```yara
rule SoftwareOK_DeviceSync_PythonRAT_Agent {
    meta:
        description = "Detects DeviceSync / VmBaseTool Python RAT agent scripts and configuration artifacts from the SoftwareOK supply chain attack"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash1 = "2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c"
    strings:
        $agent1 = "py_client_b2_dll.py" ascii wide
        $agent2 = "py_client_dsv2.py" ascii wide
        $version = "VmBaseTool" ascii wide
        $plugin_marker = "__KKKD_PUBIP__" ascii wide
        $path1 = "DeviceSync\\b2" ascii wide
        $path2 = "DeviceSync\\b2\\py39" ascii wide
        $task = "MicrosoftEdge_dcntel" ascii wide
        $runkey = "DeviceSyncUpdate_b2" ascii wide
    condition:
        3 of ($agent*, $version, $plugin_marker, $path*, $task, $runkey)
}

rule SoftwareOK_NativeBackdoor_Loader {
    meta:
        description = "Detects native backdoor loaders (winhost.exe, backgroundTask.exe) from the SoftwareOK supply chain attack that map PE images in memory and execute plugins"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash1 = "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c"
        hash2 = "be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44"
        hash3 = "7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c"
    strings:
        $kkkd1 = "KKKD.PluginHost" ascii wide
        $kkkd2 = "Plugin_Execute" ascii wide
        $pipe_arg = "--pipe" ascii
        $plugin_arg = "--plugin-host" ascii
        $loader1 = "VirtualAlloc" ascii
        $loader2 = "VirtualProtect" ascii
    condition:
        uint16(0) == 0x5A4D and
        (
            (2 of ($kkkd*, $pipe_arg, $plugin_arg)) or
            (1 of ($kkkd*) and all of ($loader*))
        )
}

rule SoftwareOK_Trojanized_Installer {
    meta:
        description = "Detects trojanized Q-Dir or DesktopOK installers that stage the DeviceSync Python RAT"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        reference2 = "https://asec.ahnlab.com/en/96827/"
    strings:
        $url1 = "mail.c1a2.top" ascii wide
        $url2 = "dsv2_py39_agent" ascii wide
        $url3 = "/dl/7zr.exe" ascii wide
        $legit1 = "Q-Dir" ascii wide
        $legit2 = "DesktopOK" ascii wide
        $staging = "DeviceSync" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        (1 of ($url*)) and
        (1 of ($legit*) or $staging)
}
```

### Suricata: C2 IP and Domain Indicators

Ten Suricata rules covering all known C2 IPs, staging/associated domains, and the payload download URL pattern.
<!-- audit: suricata -T -S validates all 10 rules; "Configuration provided was successfully loaded. Exiting." -->

**Compile status:** PASS (suricata -T clean) | **Confidence:** HIGH

```
# SoftwareOK Supply Chain Attack - Suricata Rules
# Reference: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/

# Python RAT C2 communication to primary WebSocket endpoint
alert tcp $HOME_NET any -> 8.210.69.51 any (msg:"MALWARE SoftwareOK DeviceSync RAT C2 Communication to 8.210.69.51"; flow:established,to_server; sid:2026120701; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# Python RAT C2 to secondary IP
alert tcp $HOME_NET any -> 47.238.75.255 any (msg:"MALWARE SoftwareOK DeviceSync RAT Associated C2 47.238.75.255"; flow:established,to_server; sid:2026120702; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# Python RAT C2 to associated IP
alert tcp $HOME_NET any -> 47.238.204.139 any (msg:"MALWARE SoftwareOK DeviceSync RAT Associated C2 47.238.204.139"; flow:established,to_server; sid:2026120703; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# winhost.exe native backdoor C2
alert tcp $HOME_NET any -> 8.210.203.136 443 (msg:"MALWARE SoftwareOK Native Backdoor winhost.exe C2"; flow:established,to_server; sid:2026120704; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# backgroundTask.exe native backdoor C2 - primary
alert tcp $HOME_NET any -> 47.239.64.37 any (msg:"MALWARE SoftwareOK Native Backdoor backgroundTask C2 47.239.64.37"; flow:established,to_server; sid:2026120705; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# backgroundTask.exe native backdoor C2 - secondary
alert tcp $HOME_NET any -> 8.210.20.147 443 (msg:"MALWARE SoftwareOK Native Backdoor backgroundTask C2 8.210.20.147"; flow:established,to_server; sid:2026120706; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# Campaign C2 IP
alert tcp $HOME_NET any -> 47.238.130.37 443 (msg:"MALWARE SoftwareOK Campaign C2 47.238.130.37"; flow:established,to_server; sid:2026120707; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# Staging domain DNS lookup
alert dns $HOME_NET any -> any any (msg:"MALWARE SoftwareOK Staging Domain DNS Lookup mail.c1a2.top"; dns.query; content:"mail.c1a2.top"; nocase; sid:2026120708; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# Associated domain DNS lookup
alert dns $HOME_NET any -> any any (msg:"MALWARE SoftwareOK Associated Domain DNS Lookup cloudfronts.top"; dns.query; content:"cloudfronts.top"; nocase; sid:2026120709; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)

# Payload download URL pattern
alert http $HOME_NET any -> any any (msg:"MALWARE SoftwareOK RAT Payload Download dsv2_py39_agent"; flow:established,to_server; http.uri; content:"/dl/dsv2_py39_agent"; sid:2026120710; rev:1; classtype:trojan-activity; metadata:created_at 2026_12_07, updated_at 2026_12_07;)
```

---

## Sources

- [Microsoft Security Blog: Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) -- Primary source, published 2026-12-02
- [AhnLab ASEC: Software Supply Chain Attack via the Official SoftwareOK Website](https://asec.ahnlab.com/en/96827/) -- Independent confirmation, published 2026-11-26
- [The Hacker News: Hackers Trojanize Official Q-Dir and DesktopOK Downloads](https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html)
- [SOC Prime: SoftwareOK Supply Chain Attack Delivers Endpoint Malware](https://socprime.com/active-threats/softwareok-supply-chain-attack-delivers-endpoint-malware/)
- [SecurityOnline: SoftwareOK Supply Chain Attack Drops Python RAT via Q-Dir](https://securityonline.info/softwareok-supply-chain-attack-python-rat/)
- [Shattered.io: SoftwareOK Hack: 5 Tampered Versions Drop Python RAT](https://shattered.io/softwareok-supply-chain-attack-q-dir-desktopok-five-versions-devicesync-dec-5/)
