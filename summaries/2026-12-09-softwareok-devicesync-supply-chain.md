# SoftwareOK Supply Chain Attack: DeviceSync RAT and KKKD Native Backdoor

**Date:** 2026-12-09  
**Status:** FINAL  
**Confidence:** High  
**TLP:** CLEAR  

---

## Executive Summary

A supply chain compromise of SoftwareOK, the developer of popular Windows utilities Q-Dir and DesktopOK, resulted in the distribution of trojanized installers and updaters through the vendor's official download and update channels. The tampered binaries silently deploy **DeviceSync** — a Python-based remote access trojan (RAT) self-identifying as "VmBaseTool" version 5.17.6 — while launching the legitimate application as cover. On select targets, operators additionally deployed a native Windows backdoor framework called **KKKD**, which uses a modular plugin architecture for post-compromise operations. Microsoft published a detailed technical analysis on December 2, 2026, with investigation findings as of November 9, 2026.

The attack is notable for targeting AI/ML development environments: the RAT specifically enumerates Python packages including ollama, vllm, langchain, llama_index, and mlflow, suggesting the operators are interested in organizations developing or deploying AI systems.

---

## Background

**SoftwareOK** is a small independent software vendor whose free Windows utilities — Q-Dir (a quad-pane file manager) and DesktopOK (a desktop icon layout saver) — have millions of downloads and are distributed through the vendor's website, package managers, and built-in auto-updaters. The affected Q-Dir version observed via package manager update was **12.83.0**.

The compromise of the vendor's distribution infrastructure (website and/or update server) allowed the threat actor to replace legitimate installers and updater payloads with trojanized versions. Users who downloaded or updated through normal channels received the malicious builds without any visible indication of tampering.

---

## Technical Analysis

### Stage 1: Initial Access — Trojanized Installer/Updater (T1195.002)

The trojanized installers (e.g., `Q-Dir_Installer_x64.exe`, `Q-Dir.exe`, `Q-Dir_Autoupdate.exe`, and DesktopOK equivalents) were delivered through SoftwareOK's official distribution channels. When executed, they:

1. **Launch the legitimate utility** (Q-Dir or DesktopOK) as a cover, so the user sees the expected application.
2. **Silently execute a setup component** that stages the RAT deployment.

### Stage 2: Payload Delivery — Ingress Tool Transfer (T1105)

The setup component downloads additional payloads from the staging infrastructure:

- `hxxps[:]//mail[.]c1a2[.]top/dl/7zr[.]exe` — Legitimate 7-Zip reduced extractor
- `hxxps[:]//mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z` — Compressed RAT package

The download logic uses an IP-based primary location with a domain-based fallback. The 7-Zip extractor is used to unpack the RAT archive to:

```
C:\ProgramData\Microsoft\DeviceSync\b2\
```

This directory contains a bundled 64-bit **Python 3.9** runtime (in a `py39` subdirectory) and the RAT agent scripts, eliminating any dependency on the host's installed Python.

### Stage 3: RAT Execution — Python Command Interpreter (T1059.006)

Two variants of the Python RAT agent have been observed:

- **b2 variant:** `python.exe` running `py_client_b2_dll.py`
- **dsv2 variant:** `pythonw.exe` (windowless) running `py_client_dsv2.py`

The RAT self-identifies as **VmBaseTool version 5.17.6** and communicates with C2 over **WebSocket** (unencrypted ws://) on TCP port 9876, with a secondary channel on TCP 9092.

**Registration:** On first connect, the agent sends system information including OS version, authentication data, account name, computer name, local IP, and interpreter details. The C2 server returns an authentication token for the command session.

**Application-layer encryption:** Despite using unencrypted WebSocket transport, payloads are encrypted with **AES-GCM**. File and image content is base64-encoded within encrypted messages.

**Command handlers include:**

| Handler | Function |
|---------|----------|
| `terminal.exec` | Execute commands via cmd.exe |
| `plugin.exec` | Run supplied Python code in a child interpreter |
| `screen.shot` | JPEG screen capture via Windows graphics APIs |
| File operations | Browse, read, write, delete files |
| Chunked transfer | File transfer with path, offset, length parameters |
| URL download | Download files from specified URLs |
| Relay | TCP/UDP proxy through the compromised host |
| MinIO transfer | File/directory transfer via MinIO object storage |
| Security discovery | Enumerate installed security products |

### Stage 4: Persistence (T1547.001, T1053.005)

The RAT establishes two persistence mechanisms:

1. **Registry Run Key:** Creates `DeviceSyncUpdate_b2` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, which launches the bundled Python interpreter at sign-in.

2. **Scheduled Task:** Creates `\UPnp\MicrosoftEdge_dcntel` — masquerading as a Microsoft Edge telemetry task — which also relaunches the interpreter at sign-in.

### Stage 5: Reconnaissance (T1518, T1057, T1059.001, T1059.003)

Post-compromise discovery activity includes:

- **System enumeration:** `cmd.exe` executing `ver`, `whoami /groups`, `ipconfig /all`
- **Process discovery:** Checking for ToDesk remote desktop software
- **AI/ML software inventory:** PowerShell or cmd.exe launched by the Python runtime searches `site-packages` for: `ollama`, `vllm`, `langchain`, `llama_index`, `mlflow`

### Stage 6: Native Backdoor Deployment — KKKD Framework

On select targets, operators deploy native Windows backdoors via PowerShell:

- `C:\Temp\winhost.exe` — Connects to `8[.]210[.]203[.]136:443`
- `C:\Users\Public\backgroundTask.exe` — Connects to `47[.]239[.]64[.]37:7006/7007` and `8[.]210[.]20[.]147:443`
- `C:\Users\Public\backgroundTaskHost.exe` — Additional binary created on disk

**KKKD Plugin Architecture (T1559):**

The native backdoors use a modular plugin system:

1. The main process holds the C2 connection and spawns short-lived child processes named `KKKD.PluginHost.*`
2. Parent and child communicate over **named pipes** using `--plugin-host` and `--pipe` arguments
3. The child contains a PE loader that maps executable images into memory, resolves imports, and calls the `Plugin_Execute` entry point
4. **plugin-1001:** Public IP discovery via `curl.exe` and `nslookup.exe`, marked with `__KKKD_PUBIP__`
5. **plugin-1009:** Repeatedly launched with `master#plugin-1009` argument and dynamically named pipes

---

## Indicators of Compromise

### Network Indicators

| Indicator | Type | Context |
|-----------|------|---------|
| `mail[.]c1a2[.]top` | Domain | RAT staging/download server |
| `c1a2[.]top` | Domain | Parent domain of staging infrastructure |
| `cloudfronts[.]top` | Domain | Associated infrastructure |
| `8[.]210[.]69[.]51` | IPv4 | Python RAT C2 (ports 9876, 9092) |
| `47[.]238[.]130[.]37` | IPv4 | Campaign C2 (port 443) |
| `8[.]210[.]203[.]136` | IPv4 | winhost.exe C2 (port 443) |
| `47[.]239[.]64[.]37` | IPv4 | backgroundTask.exe C2 (ports 7006, 7007) |
| `8[.]210[.]20[.]147` | IPv4 | backgroundTask.exe C2 (port 443) |
| `47[.]238[.]75[.]255` | IPv4 | Associated Python RAT infrastructure |
| `47[.]238[.]204[.]139` | IPv4 | Associated Python RAT infrastructure |

### File Hashes (SHA-256)

**Trojanized Q-Dir Installers (10):**

| SHA-256 |
|---------|
| `434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8` |
| `8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48` |
| `cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a` |
| `d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a` |
| `7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d` |
| `1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0` |
| `c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422` |
| `551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d` |
| `7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48` |
| `b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84` |

**Trojanized DesktopOK Installers (8):**

| SHA-256 |
|---------|
| `ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3` |
| `c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90` |
| `f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec` |
| `8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04` |
| `5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a` |
| `bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99` |
| `393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83` |
| `ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2` |

**RAT Components and Native Backdoors (10):**

| SHA-256 | File |
|---------|------|
| `1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d` | dsv2 runtime installer |
| `b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924` | dsv2 console installer |
| `ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6` | b2 agent archive |
| `2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55` | dsv2 agent archive |
| `2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c` | VmBaseTool Python agent |
| `288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c` | winhost.exe |
| `be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44` | backgroundTask.exe |
| `7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c` | backgroundTaskHost.exe |
| `efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1` | KKKD worker (winhost) |
| `4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535` | KKKD worker (backgroundTask) |

### File Paths and Artifacts

| Path/Artifact | Description |
|---------------|-------------|
| `C:\ProgramData\Microsoft\DeviceSync\b2\` | RAT extraction root |
| `C:\ProgramData\Microsoft\DeviceSync\b2\py39\` | Bundled Python 3.9 runtime |
| `py_client_b2_dll.py` | b2 RAT agent script |
| `py_client_dsv2.py` | dsv2 RAT agent script |
| `C:\Temp\winhost.exe` | KKKD native backdoor |
| `C:\Users\Public\backgroundTask.exe` | KKKD native backdoor |
| `C:\Users\Public\backgroundTaskHost.exe` | KKKD additional binary |
| `HKCU\...\Run\DeviceSyncUpdate_b2` | Persistence registry value |
| `\UPnp\MicrosoftEdge_dcntel` | Persistence scheduled task |

---

## MITRE ATT&CK Mapping

| Technique ID | Technique Name | Context |
|-------------|----------------|---------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Trojanized Q-Dir and DesktopOK installers/updaters |
| T1059.006 | Command and Scripting Interpreter: Python | DeviceSync RAT Python agent execution |
| T1059.001 | Command and Scripting Interpreter: PowerShell | AI/ML recon, native backdoor deployment |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | System enumeration, KKKD plugin execution |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | DeviceSyncUpdate_b2 Run key |
| T1053.005 | Scheduled Task/Job: Scheduled Task | UPnp\MicrosoftEdge_dcntel task |
| T1518 | Software Discovery | AI/ML package enumeration in site-packages |
| T1057 | Process Discovery | ToDesk process check |
| T1071.001 | Application Layer Protocol: Web Protocols | WebSocket C2 communication |
| T1105 | Ingress Tool Transfer | Download of 7zr.exe and RAT archive |
| T1559 | Inter-Process Communication | KKKD named pipe plugin framework |
| T1036 | Masquerading | System-like binary names (winhost, backgroundTask) |

---

## Detection and Remediation

### Detection Priorities

1. **Highest priority:** Python execution from `C:\ProgramData\Microsoft\DeviceSync\` — this path is unique to the attack and has essentially zero false positive rate.
2. **High priority:** Registry Run key `DeviceSyncUpdate_b2` and scheduled task `\UPnp\MicrosoftEdge_dcntel`.
3. **High priority:** Network connections to the listed C2 IP:port combinations.
4. **High priority:** `KKKD.PluginHost` process execution with `--plugin-host`/`--pipe` arguments.
5. **Medium priority:** DNS queries to `c1a2.top` and `cloudfronts.top` domains.
6. **Medium priority:** Execution of `winhost.exe` from `C:\Temp\` or `backgroundTask.exe` from `C:\Users\Public\`.

### Remediation Steps

1. **Isolate** devices with confirmed backdoor execution. Preserve installer hash, process lineage, task definition, Run-value data, and network connections.
2. **Remove** the Python RAT package from `C:\ProgramData\Microsoft\DeviceSync\`, the `DeviceSyncUpdate_b2` Run value, and the `MicrosoftEdge_dcntel` scheduled task. Remove native backdoors and KKKD plugin workers separately. Reinstalling Q-Dir or DesktopOK does NOT remove these components.
3. **Rebuild** devices from a trusted image if integrity cannot be established.
4. **Rotate credentials** accessible to compromised identities from a clean system.
5. **Verify** both backdoors and all startup entries are gone before releasing containment. Monitor for renewed launches during supervised restart.
6. **Block** the listed C2 IPs and domains at the network perimeter.
7. **Withdraw** affected Q-Dir/DesktopOK packages from internal distribution and validate replacements against separately trusted releases.

---

## Detection Rules

### Sigma Rules

#### 1. SoftwareOK DeviceSync RAT Python Agent Execution
- **File:** `softwareok_devicesync_rat_execution.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** High
- **Detection:** Python/pythonw.exe executing from DeviceSync path, or py_client_b2_dll.py/py_client_dsv2.py in command line

#### 2. SoftwareOK DeviceSync RAT Persistence via Registry Run Key
- **File:** `softwareok_devicesync_persistence.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** High
- **Detection:** Registry set to CurrentVersion\Run with DeviceSyncUpdate_b2 value

#### 3. SoftwareOK DeviceSync RAT Persistence via Scheduled Task
- **File:** `softwareok_devicesync_scheduled_task.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** High
- **Detection:** schtasks.exe creating task with UPnp and MicrosoftEdge_dcntel in command line

#### 4. SoftwareOK KKKD Native Backdoor Plugin Host Execution
- **File:** `softwareok_kkkd_plugin_host.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** High
- **Detection:** KKKD.PluginHost process or --plugin-host/--pipe arguments

#### 5. SoftwareOK Native Backdoor File Execution from Known Paths
- **File:** `softwareok_native_backdoor_paths.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** High
- **Detection:** winhost.exe from C:\Temp\ or backgroundTask/backgroundTaskHost.exe from C:\Users\Public\

#### 6. SoftwareOK DeviceSync Staging Infrastructure DNS Query
- **File:** `softwareok_devicesync_staging_download.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** High
- **Detection:** DNS queries to c1a2.top or cloudfronts.top domains

#### 7. SoftwareOK DeviceSync RAT C2 Network Connection
- **File:** `softwareok_devicesync_c2_connection.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** High
- **Detection:** Network connections to known C2 IP:port combinations (specific IP+port pairs only)

#### 7b. SoftwareOK DeviceSync Associated Infrastructure Connection (Medium Confidence)
- **File:** `softwareok_devicesync_c2_associated_infra.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** Medium
- **Detection:** Network connections to Alibaba Cloud IPs (47.238.75.255, 47.238.204.139) associated with the campaign. These cloud-hosted IPs may be reassigned; correlate with other DeviceSync indicators before actioning.

#### 8. SoftwareOK DeviceSync AI/ML Software Discovery
- **File:** `softwareok_ai_recon.yml`
- **Compile status:** ✅ Compiles (Splunk + CrowdStrike LogScale)
- **Confidence:** High
- **Detection:** Python from DeviceSync path spawning cmd/PowerShell to search site-packages for AI/ML packages

### YARA Rules

#### 9. SoftwareOK DeviceSync Python RAT (string-based)
- **File:** `softwareok_devicesync.yar` (rule: SoftwareOK_DeviceSync_Python_RAT)
- **Compile status:** ✅ Compiles
- **Confidence:** High
- **Detection:** RAT script names, VmBaseTool identifier, command handler strings

#### 10. SoftwareOK KKKD Native Backdoor (string-based)
- **File:** `softwareok_devicesync.yar` (rule: SoftwareOK_KKKD_Native_Backdoor)
- **Compile status:** ✅ Compiles
- **Confidence:** High
- **Detection:** KKKD.PluginHost, Plugin_Execute, __KKKD_PUBIP__ strings in PE files

#### 11. SoftwareOK Trojanized Installer Hashes
- **File:** `softwareok_devicesync.yar` (rule: SoftwareOK_Trojanized_Installer_Hashes)
- **Compile status:** ✅ Compiles (requires hash module)
- **Confidence:** High
- **Detection:** SHA-256 hash match against all 28 known malicious file hashes

### Suricata Rules

#### 12-21. SoftwareOK DeviceSync Network Detection Suite (10 rules)
- **File:** `softwareok_devicesync.rules`
- **Compile status:** ✅ Compiles
- **SIDs:** 2200001-2200010
- **Coverage:**
  - SID 2200001: DNS lookup for c1a2.top (High confidence)
  - SID 2200002: DNS lookup for cloudfronts.top (High confidence)
  - SID 2200003: Python RAT C2 (8.210.69.51:9876) (High confidence)
  - SID 2200004: Python RAT C2 (8.210.69.51:9092) (High confidence)
  - SID 2200005: Campaign C2 (47.238.130.37:443) (High confidence)
  - SID 2200006: KKKD C2 winhost (8.210.203.136:443) (High confidence)
  - SID 2200007: KKKD C2 backgroundTask (47.239.64.37:7006-7007) (High confidence)
  - SID 2200008: KKKD C2 backgroundTask (8.210.20.147:443) (High confidence)
  - SID 2200009: HTTP download from mail.c1a2.top/dl/ (High confidence)
  - SID 2200010: Associated infrastructure IPs (Medium confidence -- Alibaba Cloud IPs may be reassigned; validate before blocking)

---

## Microsoft Defender Detections

For organizations using Microsoft Defender, the following detections are available:

**Antivirus signatures:**
- Trojan:Win64/GlassWorm.DB!MTB
- Trojan:Win64/GlassWorm.DC!MTB
- Trojan:Win64/GlassWorm.DD!MTB
- Trojan:Python/VmBaseTool.MA!MTB
- Trojan:Python/Multiverze!rfn

**Defender for Endpoint alerts:**
- Possible initial access from an emerging threat
- Possible remote access tool activity
- Anomaly detected in ASEP registry
- Suspicious scheduled task / Task Scheduler activity
- MasqueradingFile malware prevented
- Command and Control behavior blocked

---

## Sources

- [Microsoft Security Blog: Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
