# Technical Analysis Report: SoftwareOK Trojanized Installers — Python RAT and Native Backdoor (2026-12-08)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-08
Version: FINAL

## Executive Summary

Attackers compromised the official download channel for SoftwareOK's Q-Dir and DesktopOK Windows utilities, distributing trojanized installers that bundled a Python-based remote access trojan (RAT) dubbed "VmBaseTool" (version 5.17.6) alongside the legitimate application. On some devices, a separate native backdoor with a modular plugin architecture (KKKD framework) was also deployed. The tampered installers launch the genuine utility as cover while silently unpacking a standalone Python 3.9 runtime and backdoor scripts into `C:\ProgramData\Microsoft\DeviceSync\`. Persistence is achieved via a registry Run key and a masqueraded scheduled task. The attack was first publicly reported in November 2026 by AhnLab ASEC and subsequently analyzed in depth by Microsoft on December 2, 2026. No threat actor attribution has been made. Removing Q-Dir or DesktopOK alone does not remove the RAT; the Python runtime and backdoor persist independently.

## Background: SoftwareOK Utilities (Q-Dir, DesktopOK)

SoftwareOK (softwareok.com) develops freeware Windows utilities. Q-Dir is a multi-pane file manager and DesktopOK saves/restores desktop icon layouts. Both are widely downloaded by IT administrators and power users. AhnLab confirmed affected versions include Q-Dir 12.83 through 12.85 and DesktopOK 12.82 and 12.85, though other versions are not ruled out. The software is distributed as direct downloads and through a built-in auto-update mechanism, both of which served the trojanized payloads.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| ~2026-11 (est.) | Trojanized Q-Dir and DesktopOK installers appear on SoftwareOK download channel |
| 2026-11-12 | First public disclosure of the compromise |
| 2026-11-26 | AhnLab ASEC publishes analysis with affected version numbers |
| 2026-12-02 | Microsoft Security Blog publishes detailed technical analysis |

## Root Cause: Software Supply Chain Compromise (T1195.002)

The upstream modification mechanism remains unconfirmed. The trojanized installers were served from SoftwareOK's official download channel and auto-update process. Users who downloaded or updated Q-Dir/DesktopOK received the tampered binary, which was approximately twice the size of the legitimate installer. The tampered installer embeds the legitimate utility (whose hash matches the published legitimate binary) alongside the malicious payload.

## Technical Analysis of the Malicious Payload

### 1. Initial Delivery — Trojanized Installer

The tampered installer (e.g., `Q-Dir_Installer_x64.exe`, `Q-Dir.exe`, `Q-Dir_Autoupdate.exe`) runs silently and:
1. Copies itself to the public user profile
2. Launches the genuine utility (Q-Dir or DesktopOK) as cover
3. Downloads `7zr.exe` (legitimate 7-Zip command-line extractor) from hxxps[:]//mail[.]c1a2[.]top/dl/7zr[.]exe
4. Downloads a Python 3.9 runtime + agent archive from hxxps[:]//mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z
5. Extracts the archive to `C:\ProgramData\Microsoft\DeviceSync\b2\` (b2 variant) or `C:\ProgramData\Microsoft\DeviceSync\` (dsv2 variant)

### 2. Python RAT — VmBaseTool 5.17.6

The RAT consists of Python scripts (`py_client_b2_dll.py` for the b2 variant, `py_client_dsv2.py` for dsv2) run by the bundled interpreter (`python.exe` for b2, `pythonw.exe` for dsv2).

**Capabilities:**
- **Registration:** Sends version, auth data, device info (OS, account, computer name, local IP, interpreter type). Uses a stored installation ID and server-issued token.
- **Transport:** WebSocket (ws://) with AES-GCM application-layer encryption. The transport is NOT TLS-protected.
- **Command dispatch:** Named operations including `terminal.exec`, `plugin.exec`, and `screen.shot`, each with a request ID.
- **Shell execution:** Spawns `cmd.exe` with hidden window, captures output and exit codes.
- **Python execution:** Runs supplied Python source in a child interpreter via stdin.
- **File operations:** Browse, read, write, delete, chunked reads, and URL download to local path.
- **Screenshots:** Captures desktop, encodes as JPEG, returns base64 within the encrypted channel.
- **Network relay:** Forwards TCP/UDP traffic from operator-chosen host/port through the command channel.
- **Object storage:** File/directory transfer via MinIO library.
- **Security product discovery:** Matches running processes against an embedded list of security tools.

**Observed post-compromise activity:**
- Discovery commands: `ver`, `whoami /groups`, `ipconfig /all` via cmd.exe
- PowerShell search of Python `site-packages` for AI/ML tooling: ollama, vllm, langchain, llama_index, mlflow
- Launch of native backdoor (`C:\Temp\winhost.exe`)

### 3. C2 Infrastructure

| Component | Endpoint | Protocol | Notes |
|---|---|---|---|
| Python RAT primary C2 | 8[.]210[.]69[.]51:9876 | TCP (WebSocket) | Main command channel; `/ws` path |
| Python RAT secondary | 8[.]210[.]69[.]51:9092 | TCP | Observed connections |
| Campaign C2 | 47[.]238[.]130[.]37:443 | TCP | |
| winhost.exe C2 | 8[.]210[.]203[.]136:443 | TCP | Native backdoor |
| backgroundTask.exe C2 | 47[.]239[.]64[.]37:7006, :7007 | TCP | Native backdoor |
| backgroundTask.exe C2 | 8[.]210[.]20[.]147:443 | TCP | Native backdoor |
| Associated (Python RAT) | 47[.]238[.]75[.]255 | - | |
| Associated (Python RAT) | 47[.]238[.]204[.]139 | - | |
| Local health check | 127.0.0.1:3660 | TCP | Both DeviceSync variants, not external C2 |

**Staging domains:**
- mail[.]c1a2[.]top (payload staging, under c1a2[.]top)
- cloudfronts[.]top (associated infrastructure)

### 4. Native Backdoor — KKKD Plugin Framework

Deployed as `winhost.exe` (in `C:\Temp\`) and `backgroundTask.exe` / `backgroundTaskHost.exe` (in `C:\Users\Public\`).

**Architecture:**
- Resolves APIs at runtime, copies an embedded buffer into executable memory, runs it in a thread
- Main process holds C2 connection; plugin execution in short-lived child processes named `KKKD.PluginHost.*`
- IPC via dynamically named pipes; commands include `--plugin-host` and `--pipe` arguments
- Plugin loader maps PE images into memory, resolves imports, calls `Plugin_Execute` export
- Workers launched with group argument `master#plugin-1009`

**Observed plugins:**
- plugin-1001: Public IP discovery via `cmd.exe` -> `curl.exe` and `nslookup.exe` (marker `__KKKD_PUBIP__`)
- plugin-1009: Worker/named-pipe activity (purpose not fully documented)

### 5. Persistence Mechanisms

| Mechanism | Detail |
|---|---|
| Registry Run key | HKCU `\Software\Microsoft\Windows\CurrentVersion\Run`, value `DeviceSyncUpdate_b2` — launches bundled Python interpreter at sign-in |
| Scheduled task | `\UPnp\MicrosoftEdge_dcntel` — masqueraded as Microsoft Edge telemetry |

Both relaunch the Python RAT at sign-in. Removing Q-Dir/DesktopOK does NOT remove the RAT.

### 6. Anti-Forensics / Evasion Techniques

- Masquerading: system-like filenames (`backgroundTask.exe`, `backgroundTaskHost.exe`, `winhost.exe`)
- Masqueraded Run key name (`DeviceSyncUpdate_b2`) and scheduled task path (`\UPnp\MicrosoftEdge_dcntel`)
- Legitimate utility launched as cover to avoid user suspicion
- Python RAT uses `pythonw.exe` (windowless) in dsv2 variant
- Runtime API resolution in native backdoor
- In-memory PE mapping for plugin loading

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://`
> - Domains: `[.]` replacing dots
> - IP addresses: `[.]` replacing dots

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| Q-Dir | 12.83 - 12.85 (confirmed) | Trojanized installer delivers DeviceSync RAT |
| DesktopOK | 12.82, 12.85 (confirmed) | Trojanized installer delivers DeviceSync RAT |

### File System

**Trojanized Q-Dir installers (SHA-256):**

| Hash | Description |
|------|-------------|
| `434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8` | Trojanized Q-Dir |
| `8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48` | Trojanized Q-Dir |
| `cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a` | Trojanized Q-Dir |
| `d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a` | Trojanized Q-Dir |
| `7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d` | Trojanized Q-Dir |
| `1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0` | Trojanized Q-Dir |
| `c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422` | Trojanized Q-Dir |
| `551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d` | Trojanized Q-Dir |
| `7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48` | Trojanized Q-Dir |
| `b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84` | Trojanized Q-Dir |

**Trojanized DesktopOK installers (SHA-256):**

| Hash | Description |
|------|-------------|
| `ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3` | Trojanized DesktopOK |
| `c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90` | Trojanized DesktopOK |
| `f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec` | Trojanized DesktopOK |
| `8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04` | Trojanized DesktopOK |
| `5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a` | Trojanized DesktopOK |
| `bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99` | Trojanized DesktopOK |
| `393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83` | Trojanized DesktopOK |
| `ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2` | Trojanized DesktopOK |

**Payloads and backdoors (SHA-256):**

| File | Hash | Description |
|------|------|-------------|
| dsv2 runtime installer | `1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d` | |
| dsv2 console installer | `b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924` | |
| b2 agent archive | `ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6` | |
| dsv2 agent archive | `2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55` | |
| VmBaseTool Python agent | `2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c` | |
| winhost.exe | `288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c` | Native backdoor launcher |
| backgroundTask.exe | `be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44` | Native backdoor |
| backgroundTaskHost.exe | `7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c` | Native backdoor |
| KKKD worker (winhost) | `efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1` | Plugin host worker |
| KKKD worker (backgroundTask) | `4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535` | Plugin host worker |

**Dropped file paths:**

| Platform | Path | Description |
|----------|------|-------------|
| Windows | `C:\ProgramData\Microsoft\DeviceSync\b2\` | b2 package (Python 3.9 runtime + RAT scripts) |
| Windows | `C:\ProgramData\Microsoft\DeviceSync\` | dsv2 package |
| Windows | `C:\ProgramData\Microsoft\DeviceSync\b2\py39\` | Bundled Python 3.9 interpreter |
| Windows | `C:\Temp\winhost.exe` | Native backdoor launcher |
| Windows | `C:\Users\Public\backgroundTask.exe` | Native backdoor |
| Windows | `C:\Users\Public\backgroundTaskHost.exe` | Native backdoor |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | mail[.]c1a2[.]top | Staging — payload download |
| Domain | c1a2[.]top | Staging parent domain |
| Domain | cloudfronts[.]top | Associated infrastructure |
| IP | 8[.]210[.]69[.]51:9876 | Python RAT primary C2 (WebSocket) |
| IP | 8[.]210[.]69[.]51:9092 | Python RAT secondary C2 |
| IP | 47[.]238[.]130[.]37:443 | Campaign C2 |
| IP | 8[.]210[.]203[.]136:443 | winhost.exe native backdoor C2 |
| IP | 47[.]239[.]64[.]37:7006,:7007 | backgroundTask.exe C2 |
| IP | 8[.]210[.]20[.]147:443 | backgroundTask.exe C2 |
| IP | 47[.]238[.]75[.]255 | Associated (Python RAT) |
| IP | 47[.]238[.]204[.]139 | Associated (Python RAT) |
| URL | hxxps[:]//mail[.]c1a2[.]top/dl/7zr[.]exe | 7-Zip extractor download |
| URL | hxxps[:]//mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z | RAT payload archive download |

### Behavioral

- Python/pythonw.exe launched from `\DeviceSync\b2\py39\` with agent script names `py_client_b2_dll.py` or `py_client_dsv2.py`
- Registry Run value `DeviceSyncUpdate_b2` creation
- Scheduled task `\UPnp\MicrosoftEdge_dcntel` creation
- cmd.exe/PowerShell spawned by bundled Python running discovery commands
- PowerShell searching `site-packages` for AI/ML libraries (ollama, vllm, langchain, llama_index, mlflow)
- Processes named `KKKD.PluginHost.*` with `--plugin-host` and `--pipe` arguments
- Local listener on 127.0.0.1:3660
- WebSocket connections to port 9876 without TLS

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Trojanized Q-Dir and DesktopOK installers served from official download channel |
| T1059.006 | Command and Scripting Interpreter: Python | Python RAT (VmBaseTool) executed via bundled Python 3.9 runtime |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell used for site-packages discovery of AI/ML tools |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | cmd.exe used for discovery commands and native backdoor operations |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | HKCU Run value `DeviceSyncUpdate_b2` for RAT persistence |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Task `\UPnp\MicrosoftEdge_dcntel` for RAT persistence |
| T1036 | Masquerading | System-like filenames and task names (backgroundTask.exe, MicrosoftEdge_dcntel) |
| T1518 | Software Discovery | RAT enumerates security tools and AI/ML software |
| T1082 | System Information Discovery | ver, whoami /groups, ipconfig /all commands |
| T1057 | Process Discovery | Matches processes against embedded security product list |
| T1071.001 | Application Layer Protocol: Web Protocols | WebSocket C2 communication |
| T1105 | Ingress Tool Transfer | Download of 7zr.exe and Python runtime/agent archive |
| T1559 | Inter-Process Communication | Named pipes for KKKD plugin framework IPC |

## Impact Assessment

The impact is significant due to the supply-chain vector: any organization or individual who downloaded or updated Q-Dir or DesktopOK during the compromise window received the trojanized binary through a trusted channel. The RAT provides full remote access including shell execution, file operations, screenshots, and network relay. The separate native backdoor with its modular plugin architecture adds a second, independent access channel. The targeting of AI/ML tooling suggests interest in organizations running LLM or ML workloads. No victim count has been published.

## Detection & Remediation

### Immediate Detection

```powershell
# Check for DeviceSync directory
Test-Path "C:\ProgramData\Microsoft\DeviceSync" 

# Check for RAT persistence
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" | Select-Object DeviceSyncUpdate_b2

# Check for masqueraded scheduled task
schtasks /query /TN "\UPnp\MicrosoftEdge_dcntel" 2>$null

# Check for native backdoor files
Test-Path "C:\Temp\winhost.exe"
Test-Path "C:\Users\Public\backgroundTask.exe"
Test-Path "C:\Users\Public\backgroundTaskHost.exe"

# Check for KKKD plugin processes
Get-Process | Where-Object { $_.ProcessName -like "KKKD.PluginHost*" }
```

### Remediation

1. **Isolate** affected systems from the network immediately
2. **Remove** the DeviceSync directory: `Remove-Item -Recurse "C:\ProgramData\Microsoft\DeviceSync"`
3. **Remove** the registry Run value: `Remove-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "DeviceSyncUpdate_b2"`
4. **Remove** the scheduled task: `schtasks /delete /TN "\UPnp\MicrosoftEdge_dcntel" /F`
5. **Remove** native backdoor files: `winhost.exe`, `backgroundTask.exe`, `backgroundTaskHost.exe`
6. **Block** C2 IPs and domains at the firewall/proxy level
7. **Verify** Q-Dir/DesktopOK binary hashes against known-good values
8. **Rotate** credentials on affected systems (the RAT has full shell access)
9. **Investigate** lateral movement from affected systems

### Long-Term Hardening

- Implement application allowlisting to prevent execution from unexpected paths like `C:\ProgramData\Microsoft\DeviceSync\`
- Monitor for Python interpreters running from non-standard locations
- Validate software supply chains: verify binary signatures and hashes before deployment
- Block outbound connections to non-standard ports (9876, 9092, 7006, 7007)
- Monitor registry Run keys and scheduled tasks for unexpected additions

## Detection Rules

The rules below cover the SoftwareOK DeviceSync Python RAT execution chain, persistence mechanisms, native KKKD backdoor, and C2 infrastructure. Caveat: network IOC rules (IP/domain-based) have a limited shelf life and should be reviewed if the C2 infrastructure is reassigned.

### Sigma: SoftwareOK DeviceSync Python RAT Execution From ProgramData

Detects Python/pythonw launched from the DeviceSync directory or with RAT script names.
compile: Splunk/LogScale convert pass | confidence: high

```yaml
title: SoftwareOK DeviceSync Python RAT Execution From ProgramData
id: 7a3c1e4b-9f2d-4a6e-8b7c-1d5e8f0a3c2b
status: experimental
description: >
    Detects execution of Python or pythonw from the DeviceSync directory
    under ProgramData, characteristic of the SoftwareOK supply-chain
    Python RAT (VmBaseTool). The trojanized Q-Dir and DesktopOK installers
    unpack a bundled Python 3.9 runtime to this location.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1059.006
    - attack.t1195.002
logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|contains: '\Microsoft\DeviceSync\'
        Image|endswith:
            - '\python.exe'
            - '\pythonw.exe'
    selection_script:
        CommandLine|contains:
            - 'py_client_b2_dll.py'
            - 'py_client_dsv2.py'
    condition: selection_image or selection_script
falsepositives:
    - Legitimate software using the same directory name under ProgramData (unlikely)
level: high
```

<!-- audit: sigma check skipped (MITRE ATT&CK feed 403'd by egress proxy); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Field names: Image, CommandLine — standard Sysmon/4688 fields. Values NOT defanged per logsource-encoding.md. -->

### Sigma: SoftwareOK DeviceSync RAT Registry Run Key Persistence

Detects creation of the DeviceSyncUpdate_b2 registry Run value.
compile: Splunk/LogScale convert pass | confidence: high

```yaml
title: SoftwareOK DeviceSync RAT Registry Run Key Persistence
id: 8b4d2f5c-0a3e-5b7f-9c8d-2e6f9a1b4d3c
status: experimental
description: >
    Detects creation of the DeviceSyncUpdate_b2 registry Run value under
    HKCU, used by the SoftwareOK supply-chain Python RAT for persistence
    at user sign-in.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|contains: '\Software\Microsoft\Windows\CurrentVersion\Run'
        TargetObject|endswith: '\DeviceSyncUpdate_b2'
    condition: selection
falsepositives:
    - None known
level: critical
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. logsource: registry_set + windows (Sysmon EID 13). TargetObject field standard for registry_set. -->

### Sigma: SoftwareOK DeviceSync RAT Scheduled Task Persistence

Detects schtasks.exe creating the MicrosoftEdge_dcntel task.
compile: Splunk/LogScale convert pass | confidence: high

```yaml
title: SoftwareOK DeviceSync RAT Scheduled Task Persistence
id: 9c5e3a6d-1b4f-6c8a-0d9e-3f7a0b2c5e4d
status: experimental
description: >
    Detects creation of the MicrosoftEdge_dcntel scheduled task under
    the \UPnp\ path, a masqueraded persistence mechanism used by the
    SoftwareOK supply-chain attack to relaunch the DeviceSync Python RAT.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_schtasks:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains|all:
            - 'MicrosoftEdge_dcntel'
            - '/create'
    condition: selection_schtasks
falsepositives:
    - None known; the task name is specific to this threat
level: critical
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. CommandLine|contains|all ensures both substrings present. Task name unique to this campaign. -->

### Sigma: SoftwareOK KKKD Native Backdoor Plugin Host Execution

Detects KKKD.PluginHost processes with characteristic arguments.
compile: Splunk/LogScale convert pass | confidence: high

```yaml
title: SoftwareOK KKKD Native Backdoor Plugin Host Execution
id: 0d6f4b7e-2c5a-7d9b-1e0f-4a8b1c3d6f5e
status: experimental
description: >
    Detects execution of KKKD.PluginHost child processes with characteristic
    command-line arguments (--plugin-host and --pipe), used by the native
    backdoor component of the SoftwareOK supply-chain attack for modular
    plugin execution via named pipes.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1059.003
    - attack.t1559
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains|all:
            - '--plugin-host'
            - '--pipe'
        Image|contains: 'KKKD.PluginHost'
    condition: selection
falsepositives:
    - None known; the KKKD.PluginHost process name is specific to this threat
level: critical
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. KKKD.PluginHost is a unique indicator from Microsoft's analysis. -->

### Sigma: SoftwareOK DeviceSync RAT Network Connection to Known C2

Detects outbound connections to known C2 IPs and ports.
compile: Splunk/LogScale convert pass | confidence: medium — C2 IPs may be reassigned

```yaml
title: SoftwareOK DeviceSync RAT Network Connection to Known C2
id: 1e7a5c8f-3d6b-8e0c-2f1a-5b9c2d4e7a6f
status: experimental
description: >
    Detects outbound network connections to known C2 IP addresses and ports
    associated with the SoftwareOK supply-chain Python RAT and native
    backdoor infrastructure.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1071.001
    - attack.t1105
logsource:
    category: network_connection
    product: windows
detection:
    selection_python_rat_primary:
        DestinationIp: '8.210.69.51'
        DestinationPort:
            - 9876
            - 9092
    selection_campaign_c2:
        DestinationIp: '47.238.130.37'
        DestinationPort: 443
    selection_winhost:
        DestinationIp: '8.210.203.136'
        DestinationPort: 443
    selection_backgroundtask:
        DestinationIp: '47.239.64.37'
        DestinationPort:
            - 7006
            - 7007
    selection_backgroundtask2:
        DestinationIp: '8.210.20.147'
        DestinationPort: 443
    condition: 1 of selection_*
falsepositives:
    - Legitimate traffic to these IPs is unlikely but possible if the IPs are reassigned
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. IOC values NOT defanged per logsource-encoding.md. Network IOC rules have limited shelf life. DestinationIp/DestinationPort standard Sysmon EID 3 fields. -->

### Sigma: SoftwareOK DeviceSync RAT Host Discovery Commands

Detects discovery commands spawned from the DeviceSync Python runtime.
compile: Splunk/LogScale convert pass | confidence: medium — parent path anchor reduces FPs but cmd.exe discovery is common

```yaml
title: SoftwareOK DeviceSync RAT Host Discovery Commands
id: 2f8b6d9a-4e7c-9f1d-3a2b-6c0d3e5f8b7a
status: experimental
description: >
    Detects one or more of the discovery commands (ver, whoami /groups,
    ipconfig /all) executed by the DeviceSync Python RAT via cmd.exe,
    where the parent process is python.exe or pythonw.exe from ProgramData.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1059.003
    - attack.t1082
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|contains: '\ProgramData\Microsoft\DeviceSync\'
        ParentImage|endswith:
            - '\python.exe'
            - '\pythonw.exe'
    selection_discovery:
        Image|endswith: '\cmd.exe'
        CommandLine|contains:
            - '/c ver'
            - 'whoami'
            - 'ipconfig'
    condition: selection_parent and selection_discovery
falsepositives:
    - Legitimate Python applications running from ProgramData that call system commands
level: medium
```

<!-- revision: changed 'ver' to '/c ver' to avoid 3-char substring FP (server, convert, etc.); fixed description "specific sequence" -> "one or more of the discovery commands" (logic is OR, not sequence). -->
<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. ParentImage anchor to DeviceSync path narrows scope. '/c ver' matches documented cmd.exe /c ver execution pattern. -->

### Sigma: SoftwareOK DeviceSync RAT File Drop in ProgramData

Detects creation of RAT scripts or Python runtime in the DeviceSync path.
compile: Splunk/LogScale convert pass | confidence: high

```yaml
title: SoftwareOK DeviceSync RAT File Drop in ProgramData
id: 3a9c7e0b-5f8d-0a2e-4b3c-7d1e4f6a9c8b
status: experimental
description: >
    Detects creation of Python RAT agent scripts or the DeviceSync
    directory structure under ProgramData, indicating the SoftwareOK
    supply-chain trojanized installer has unpacked its payload.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1105
logsource:
    category: file_event
    product: windows
detection:
    selection_scripts:
        TargetFilename|endswith:
            - '\py_client_b2_dll.py'
            - '\py_client_dsv2.py'
    selection_path:
        TargetFilename|contains: '\ProgramData\Microsoft\DeviceSync\'
        TargetFilename|endswith:
            - '\python.exe'
            - '\pythonw.exe'
    condition: selection_scripts or selection_path
falsepositives:
    - Legitimate software installing Python runtimes to this path (unlikely)
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Script filenames unique to this campaign. TargetFilename standard Sysmon EID 11 field. -->

### Sigma: SoftwareOK Native Backdoor File Drop

Detects creation of native backdoor executables in characteristic paths.
compile: Splunk/LogScale convert pass | confidence: medium — file paths could overlap with legitimate software

```yaml
title: SoftwareOK Native Backdoor File Drop
id: 4b0d8f1c-6a9e-1b3f-5c4d-8e2f5a7b0d9c
status: experimental
description: >
    Detects creation of the native backdoor executables (winhost.exe in
    C:\Temp or backgroundTask.exe/backgroundTaskHost.exe in C:\Users\Public)
    associated with the SoftwareOK supply-chain attack.
references:
    - https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1105
logsource:
    category: file_event
    product: windows
detection:
    selection_winhost:
        TargetFilename: 'C:\Temp\winhost.exe'
    selection_backgroundtask:
        TargetFilename:
            - 'C:\Users\Public\backgroundTask.exe'
            - 'C:\Users\Public\backgroundTaskHost.exe'
    condition: 1 of selection_*
falsepositives:
    - Legitimate software named winhost.exe in C:\Temp (uncommon)
    - Legitimate software named backgroundTask.exe in C:\Users\Public (uncommon)
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Full path matches reduce FPs but generic names like backgroundTask.exe could have benign origins. -->

### YARA: VmBaseTool Python RAT Strings

Detects VmBaseTool Python RAT scripts by characteristic function names, command dispatch operations, and agent identifiers.
compile: yarac exit 0 | confidence: medium — string-based detection on script files

```yara
rule Malware_SoftwareOK_VmBaseTool_Python_RAT
{
    meta:
        description = "Detects VmBaseTool Python RAT scripts used in the SoftwareOK supply-chain attack. Matches characteristic function names, command dispatch operations, and agent identifiers found in py_client_b2_dll.py and py_client_dsv2.py."
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        tlp = "WHITE"
        severity = "high"

    strings:
        $agent_id1 = "VmBaseTool" ascii
        $agent_id2 = "py_client_b2_dll" ascii
        $agent_id3 = "py_client_dsv2" ascii
        $cmd1 = "terminal.exec" ascii
        $cmd2 = "plugin.exec" ascii
        $cmd3 = "screen.shot" ascii
        $path1 = "DeviceSync" ascii
        $path2 = "DeviceSyncUpdate_b2" ascii
        $net1 = "9876" ascii
        $net2 = "/ws" ascii

    condition:
        filesize < 500KB and
        (
            (1 of ($agent_id*) and 2 of ($cmd*)) or
            (2 of ($agent_id*) and 1 of ($path*)) or
            ($agent_id1 and 1 of ($cmd*) and 1 of ($net*))
        )
}
```

<!-- audit: yarac softwareok-devicesync-python-rat.yar /dev/null exit 0. String-based rule; requires multiple string matches from different categories to minimize FPs. filesize < 500KB scopes to script-sized files. -->

### YARA: KKKD Native Backdoor

Detects the native backdoor PE files via KKKD plugin framework strings.
compile: yarac exit 0 | confidence: medium — relies on string combinations unique to KKKD framework

```yara
rule Malware_SoftwareOK_KKKD_Native_Backdoor
{
    meta:
        description = "Detects the native backdoor component (winhost.exe / backgroundTask.exe) from the SoftwareOK supply-chain attack. Matches the KKKD plugin framework strings and characteristic export/command patterns."
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash = "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c"
        tlp = "WHITE"
        severity = "high"

    strings:
        $kkkd1 = "KKKD.PluginHost" ascii wide
        $kkkd2 = "__KKKD_PUBIP__" ascii wide
        $kkkd3 = "master#plugin-" ascii wide
        $arg1 = "--plugin-host" ascii wide
        $arg2 = "--pipe" ascii wide
        $export1 = "Plugin_Execute" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        (
            (2 of ($kkkd*)) or
            ($kkkd1 and 1 of ($arg*)) or
            ($export1 and 1 of ($kkkd*))
        )
}
```

<!-- audit: yarac softwareok-devicesync-python-rat.yar /dev/null exit 0. PE header check (MZ) + size constraint + KKKD-specific strings. KKKD.PluginHost, __KKKD_PUBIP__, master#plugin- are unique indicators from Microsoft's analysis. -->

### YARA: Trojanized Installer Hash Matching

Matches known trojanized installer SHA-256 hashes (requires YARA hash module).
compile: yarac exit 0 | confidence: high — exact hash match

```yara
import "hash"

rule Malware_SoftwareOK_Trojanized_Installer_Hashes
{
    meta:
        description = "Detects known trojanized SoftwareOK installers and associated payload/backdoor binaries by SHA256 hash."
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        tlp = "WHITE"
        severity = "critical"

    condition:
        // Trojanized Q-Dir installers (10)
        hash.sha256(0, filesize) == "434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8" or
        hash.sha256(0, filesize) == "8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48" or
        hash.sha256(0, filesize) == "cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a" or
        hash.sha256(0, filesize) == "d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a" or
        hash.sha256(0, filesize) == "7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d" or
        hash.sha256(0, filesize) == "1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0" or
        hash.sha256(0, filesize) == "c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422" or
        hash.sha256(0, filesize) == "551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d" or
        hash.sha256(0, filesize) == "7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48" or
        hash.sha256(0, filesize) == "b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84" or
        // Trojanized DesktopOK installers (8)
        hash.sha256(0, filesize) == "ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3" or
        hash.sha256(0, filesize) == "c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90" or
        hash.sha256(0, filesize) == "f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec" or
        hash.sha256(0, filesize) == "8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04" or
        hash.sha256(0, filesize) == "5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a" or
        hash.sha256(0, filesize) == "bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99" or
        hash.sha256(0, filesize) == "393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83" or
        hash.sha256(0, filesize) == "ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2" or
        // Payloads and backdoors (10)
        hash.sha256(0, filesize) == "1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d" or
        hash.sha256(0, filesize) == "b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924" or
        hash.sha256(0, filesize) == "ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6" or
        hash.sha256(0, filesize) == "2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55" or
        hash.sha256(0, filesize) == "2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c" or
        hash.sha256(0, filesize) == "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c" or
        hash.sha256(0, filesize) == "be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44" or
        hash.sha256(0, filesize) == "7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c" or
        hash.sha256(0, filesize) == "efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1" or
        hash.sha256(0, filesize) == "4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535"
}
```

<!-- revision: moved import "hash" to top of .yar file (compilation-breaking in YARA 4.x when after preceding rules); expanded from 10 to 28 hashes (all published IOCs); updated description to cover payload/backdoor binaries not just installers. -->
<!-- audit: yarac exit 0. Pure hash-match rule; high confidence but only catches known samples. Requires YARA hash module support on the scanning platform. All 28 SHA-256 hashes from report IOC tables included. -->

### Suricata: DNS Query for Staging/C2 Domains

Detects DNS queries for c1a2[.]top and cloudfronts[.]top.
compile: suricata -T exit 0 | confidence: high

```
alert dns $HOME_NET any -> any any (msg:"Actioner - SoftwareOK DeviceSync DNS Query for Staging Domain c1a2.top"; flow:to_server; dns.query; content:"c1a2.top"; endswith; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-08; sid:2100200; rev:2;)

alert dns $HOME_NET any -> any any (msg:"Actioner - SoftwareOK DeviceSync DNS Query for C2 Domain cloudfronts.top"; flow:to_server; dns.query; content:"cloudfronts.top"; endswith; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-08; sid:2100201; rev:2;)
```

<!-- revision: added endswith; after domain content in sid:2100200 and sid:2100201 to prevent substring matching; bumped rev to 2. -->
<!-- audit: suricata -T -S softwareok-devicesync-c2.suricata.rules -l /tmp/actioner exit 0 ("Configuration provided was successfully loaded. Exiting."). dns.query sticky buffer with dns protocol per Suricata spec. Domain values NOT defanged per logsource-encoding.md. -->

### Suricata: C2 IP Connections

Detects TCP connections to known C2 IPs on specific ports.
compile: suricata -T exit 0 | confidence: medium — IPs may be reassigned

```
alert tcp $HOME_NET any -> 8.210.69.51 9876 (msg:"Actioner - SoftwareOK DeviceSync Python RAT WebSocket C2 to 8.210.69.51:9876"; flow:established,to_server; content:"/ws"; fast_pattern; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-08; sid:2100202; rev:1;)

alert tcp $HOME_NET any -> 47.238.130.37 443 (msg:"Actioner - SoftwareOK DeviceSync Campaign C2 to 47.238.130.37:443"; flow:established,to_server; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-08; sid:2100203; rev:1;)

alert tcp $HOME_NET any -> 8.210.203.136 443 (msg:"Actioner - SoftwareOK Native Backdoor winhost C2 to 8.210.203.136:443"; flow:established,to_server; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-08; sid:2100204; rev:1;)

alert tcp $HOME_NET any -> 47.239.64.37 [7006,7007] (msg:"Actioner - SoftwareOK Native Backdoor backgroundTask C2 to 47.239.64.37"; flow:established,to_server; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created_at 2026-12-08; sid:2100205; rev:1;)
```

<!-- audit: suricata -T exit 0. IP-based rules have limited shelf life; review for IP reassignment periodically. IP values NOT defanged per logsource-encoding.md. -->

### Snort 3: C2 IP Connections

Detects TCP connections to known C2 infrastructure.
compile: uncompiled (structural check only) — snort not installed in validation environment

```
alert tcp $HOME_NET any -> [8.210.69.51] 9876 (msg:"Actioner - SoftwareOK DeviceSync Python RAT C2 Connection to 8.210.69.51:9876"; flow:established,to_server; content:"/ws"; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-08; sid:2100100; rev:1;)

alert tcp $HOME_NET any -> [47.238.130.37] 443 (msg:"Actioner - SoftwareOK DeviceSync Campaign C2 Connection to 47.238.130.37:443"; flow:established,to_server; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-08; sid:2100101; rev:1;)

alert tcp $HOME_NET any -> [8.210.203.136] 443 (msg:"Actioner - SoftwareOK Native Backdoor winhost C2 Connection to 8.210.203.136:443"; flow:established,to_server; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-08; sid:2100102; rev:1;)

alert tcp $HOME_NET any -> [47.239.64.37] [7006,7007] (msg:"Actioner - SoftwareOK Native Backdoor backgroundTask C2 Connection to 47.239.64.37"; flow:established,to_server; classtype:trojan-activity; reference:url,www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/; metadata:author Actioner, created 2026-12-08; sid:2100103; rev:1;)
```

<!-- revision: removed space after comma in flow:established,to_server across all 4 snort rules (sid:2100100-2100103). -->
<!-- audit: snort binary not available in validation environment; structural check only. Rule structure follows Snort 3 reference: action protocol src port -> dst port (options;). All required fields present (msg, sid, rev). flow keyword included for TCP rules. IP values NOT defanged per logsource-encoding.md. -->

## Lessons Learned

This attack reinforces the persistent threat of software supply chain compromises affecting even niche utilities. The attackers exploited the trust users place in official download channels and auto-update mechanisms. The targeting of AI/ML tooling (ollama, vllm, langchain, llama_index, mlflow) in the discovery phase suggests evolving attacker interest in organizations running LLM workloads. The dual-payload approach (Python RAT + native backdoor) provides redundant access channels, complicating remediation for defenders who discover and clean only one component. Organizations should validate software integrity through hash verification independent of the download channel, and monitor for Python interpreters executing from non-standard paths like ProgramData.

## Sources

- [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) — primary technical analysis with full IOC set, process chains, and C2 infrastructure
- [The Hacker News](https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html) — initial reporting on the trojanized installers
- [BleepingComputer](https://www.bleepingcomputer.com/news/security/q-dir-and-desktopok-Windows-utilities-compromised-to-push-Python-rat/) — coverage of the compromise and affected versions
- [SecurityOnline](https://securityonline.info/softwareok-supply-chain-attack-devicesync-rat/) — additional technical details and IOC context
- [CSO Online](https://www.csoonline.com/article/4256263/attackers-hijack-softwareok-downloads-to-spread-a-python-rat-and-a-native-backdoor.html) — attack overview and remediation guidance

---
*Report generated by Actioner*
