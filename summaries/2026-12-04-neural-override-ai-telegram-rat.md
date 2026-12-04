# Technical Analysis Report: Neural Override — AI-Assisted Python RAT with Telegram C2 (2026-12-04)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-04
Version: 1 (DRAFT)

## Executive Summary

Neural Override is a Python-based Remote Access Trojan (RAT) targeting Windows systems, controlled via Telegram Bot API and augmented with large language model (LLM) integration for autonomous attack planning. Analyzed by Palo Alto Unit 42 (published 2026-12-02), the malware evolved through at least six builds over approximately one month, expanding from 8 manual commands to 61 functions and 92 command tokens. It carries modules for ransomware (RSA-2048/AES-256), DDoS, Monero mining (XMRig), Chrome credential theft, Windows Defender evasion, and SCADA attack tasking (via an external `scada_commander.py` module that was not recovered in the wild). Approximately two-thirds of the code is non-functional stubs or LLM-deferred logic. The operator is a Russian-speaking actor using the Telegram handle @Xakmee. The SCADA capability references Modbus scanning and aligns with CISA advisory AA26-231A on AI-generated PLC exploitation scripts, though no ICS victims have been identified. The malware is significant as a real-world example of an AI-planning loop integrated directly into a RAT's operational cycle.

## Background: AI-Augmented RAT Architecture

Neural Override represents an emerging class of malware that integrates LLM capabilities directly into the attack chain. The RAT uses a dual-AI architecture: a local DialoGPT-medium model as a fallback, and OpenRouter's free-tier API (`openrouter/free` model) as the primary planning engine. Every 300 seconds, the `autopilot_loop()` function collects host telemetry (hostname, OS, IP, running processes, disk usage) and submits it to the LLM with a system prompt identifying the bot as "Neural Override v9.3 bot-helper." The LLM returns attack plans that are executed through `execute_plan()` and `handle_command()`. The `evolve_bot()` function sends the first 8,000 characters of its own source code to the LLM and overwrites itself with the output — a rudimentary self-modification capability.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| ~2026-07-08 (Build 1) | Minimal Telegram bot with 8 capabilities, no AI integration |
| ~2026-07 (Build 2) | neural_override_v3.py: OpenRouter AI integration, autopilot loop, 19 capabilities |
| ~2026-07 (Build 3) | neural_override_v9.2/v9.3.py: Expansion to 61 functions, SCADA stub |
| ~2026-07 (Build 4) | Compiled v9 .pyc, 127 KB |
| ~2026-07 (Build 5) | NeuralOverride.exe: PyInstaller 6.x PE, 214 MB, 92 command tokens |
| ~2026-07 (Build 6) | Rollback to v3 codebase, 19 functions |
| 2026-08-19 | CISA advisory AA26-231A: AI-generated PLC exploitation scripts targeting Siemens S7 |
| 2026-12-02 | Palo Alto Unit 42 publishes analysis |

## Root Cause: Telegram as C2 Platform

Initial access vector is not documented in the Unit 42 report. The RAT's command-and-control relies entirely on Telegram's Bot API for command dispatch and data exfiltration, using a polling loop (`getUpdates`) to receive operator commands and `sendMessage` to return results. This approach leverages Telegram's encrypted, widely-used infrastructure to blend C2 traffic with legitimate application traffic.

## Technical Analysis of the Malicious Payload

### 1. RAT Core and AI Planning Loop

The core dispatcher `handle_command()` processes operator commands received via Telegram. The `autopilot_loop()` thread runs every 300 seconds, collecting system telemetry and sending it to the OpenRouter LLM for autonomous attack planning. The `ask_ai()` function tries the local DialoGPT-medium model first, then falls back to OpenRouter at `openrouter[.]ai/api/v1/chat/completions`. Key function names include `execute_plan()`, `analyze_and_act()`, `evolve_bot()`, `polymorph_virus()`, and `init_local_ai()`.

Build artifacts range from Python 3.13 `.pyc` bytecode (55-80 KB) to a full PyInstaller 6.x PE executable (214 MB). The LLM API key (`sk-or-v1-d72076961[REDACTED]`) was partially redacted by Unit 42 but reported as valid, and the LLM account ID is `user_3CD8sdjJ7nNeLOGEDUrLU8B52WF`.

### 2. Attack Modules

**Ransomware** (`start_ransomware()`): Generates an RSA-2048 key pair and a 256-bit AES key with per-file IV. Uses PKCS7 padding and OAEP wrapping. Encrypts files with extensions `.db`, `.docx`, `.jpg`, `.pdf`, `.png`, `.pptx`, `.py`, `.txt`, `.xlsx`, `.zip` in the user's home directory, appending `.encrypted`. The wrapped AES key is written to `key.enc`. The Monero wallet address is truncated and non-functional.

**Credential theft** (`get_chrome_passwords()`): Reads Chrome's `Login Data` SQLite database, extracting `origin_url`, `username_value`, and `password_value`. Does not implement DPAPI decryption; exfiltrates encrypted blobs via Telegram.

**DDoS** (`start_ddos()`): Floods a target with HTTP requests from the infected host.

**Mining** (`start_miner()`): Runs XMRig for Monero cryptocurrency mining.

**Lateral movement** (`spread()`): Uses nmap to scan for SMB-accessible hosts.

**SCADA** (`scada_attack()`): Invokes `python scada_commander.py --command shutdown`. The `scada_commander.py` module was not recovered; the SCADA capability is a framework/stub referencing Modbus scanning against the placeholder subnet `192.168.1[.]0/24`.

### 3. C2 Infrastructure

| Component | Value |
|-----------|-------|
| Telegram bot | @Skibidi_16_bot (Bot ID 7122631458, display name "Pomoshnik") |
| Telegram bot token | `7122631458:AAG9EWA4[REDACTED]` (partially redacted) |
| Operator chat ID | `5841362765` |
| Operator handle | @Xakmee (display name "XD") |
| Operator channel | @Vsom_Cheat_Crark_Meln |
| Telegram API | `api.telegram[.]org` (HTTPS polling loop) |
| Webhook | `manybot[.]io/webhook/7122631458/...` |
| LLM endpoint | `openrouter[.]ai/api/v1/chat/completions` |
| LLM API key | `sk-or-v1-d72076961[REDACTED]` |
| LLM account ID | `user_3CD8sdjJ7nNeLOGEDUrLU8B52WF` |
| LLM model | `openrouter/free` |
| Placeholder C2 | `your-c2[.]com` (BIOS infection URL) |

### 4. Platform-Specific Behavior

#### Windows

This is a Windows-only RAT. All persistence mechanisms, credential theft, and Defender evasion are Windows-specific:

- **Persistence name:** SystemHelper.py / SystemHelper.exe / SystemHelper_backup.py
- **Registry:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper`
- **Scheduled tasks:** `SystemHelper` (logon trigger), `SystemHelperPeriodic` (every 30 minutes)
- **Windows service:** `SystemHelper` (automatic start)
- **Startup folder:** `shell:startup` with SystemHelper.exe and SystemHelper.py
- **System copies:** `C:\Windows\System32\`, `%SystemRoot%\System32\drivers\`, `%SystemRoot%\Temp\`, `%SystemRoot%\System32\Tasks\`
- **Self-restoration backup:** `%TEMP%` directory
- **USB spreading:** `autorun.inf` pointing to `SystemHelper.py`

### 5. Anti-Forensics / Evasion Techniques

**Defender evasion** (`bypass_av()`): Runs nine `Set-MpPreference` PowerShell commands (specific parameters not reproduced by Unit 42) to disable real-time monitoring, behavior monitoring, and other Defender features. Adds registry entries to suppress Defender notifications.

**Self-modification** (`evolve_bot()`): Sends its own source code to the LLM and overwrites itself with the returned output — a rudimentary polymorphic capability.

**Masquerading:** Uses the legitimate-sounding name "SystemHelper" across all persistence artifacts.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`, `c2[.]attacker[.]net`)
> - IP addresses: `[.]` replacing dots (e.g., `192.168[.]1[.]0`)

### File System

| Platform | Path / Filename | Hash (SHA256) | Description |
|----------|----------------|---------------|-------------|
| Windows | (Build 1) | `7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e` | Python 3.13 .pyc, minimal Telegram bot, 8 capabilities (59,843 bytes) |
| Windows | neural_override_v3.py | `e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9` | Python 3.13 .pyc, OpenRouter AI, 19 capabilities (57,727 bytes) |
| Windows | neural_override_v9.2.py / v9.3.py | `cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0` | Python source (UTF-8), 61 functions (79,887 bytes) |
| Windows | neural_override_v9.py | `fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1` | Python 3.13 .pyc, compiled v9 (127,373 bytes) |
| Windows | NeuralOverride.exe | `bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d` | PE32+ x86-64 GUI, PyInstaller 6.x, 92 command tokens (214,234,082 bytes) |
| Windows | neural_override_v3.py | `5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657` | Python 3.13 .pyc, rollback to v3, 19 functions (55,729 bytes) |
| Windows | SystemHelper.py / .exe | — | Persistence copies (various locations) |
| Windows | SystemHelper_backup.py | — | Self-restoration backup in %TEMP% |
| Windows | key.enc | — | RSA-wrapped AES key (ransomware artifact) |
| Windows | autorun.inf | — | USB spreading vector |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | `api.telegram[.]org` | Telegram Bot API C2 (polling + exfiltration) |
| Domain | `openrouter[.]ai` | LLM API for autonomous attack planning |
| Domain | `manybot[.]io` | Telegram webhook relay |
| Domain | `your-c2[.]com` | Placeholder BIOS infection URL |
| Telegram Bot ID | `7122631458` | Bot ID for @Skibidi_16_bot |
| Telegram Chat ID | `5841362765` | Operator chat ID (@Xakmee) |
| URI Pattern | `/bot7122631458:AAG9EWA4*/sendMessage` | Telegram C2 send pattern |
| URI Pattern | `/bot7122631458:AAG9EWA4*/getUpdates` | Telegram C2 polling pattern |
| URI Pattern | `/api/v1/chat/completions` | OpenRouter LLM API endpoint |
| Subnet | `192.168.1[.]0/24` | Placeholder Modbus/SMB scan target |

### Behavioral

- Python process making HTTPS connections to both `api.telegram[.]org` and `openrouter[.]ai` from the same host
- Periodic 300-second interval host telemetry collection (hostname, OS, IP, processes, disk)
- Registry key creation at `HKCU\...\Run\SystemHelper`
- Scheduled task creation: `SystemHelper` and `SystemHelperPeriodic`
- Windows service creation: `SystemHelper` with automatic start
- File copies to `System32`, `System32\drivers`, `System32\Tasks`, `%SystemRoot%\Temp`
- PowerShell `Set-MpPreference` commands disabling Defender features
- Chrome `Login Data` SQLite database access
- File encryption with `.encrypted` extension in user home directory
- `autorun.inf` creation on removable drives
- nmap scanning for SMB hosts
- Execution of `scada_commander.py --command shutdown`

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1059.006 | Command and Scripting Interpreter: Python | RAT is written in Python 3.13, delivered as .pyc and PyInstaller PE |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | `HKCU\...\Run\SystemHelper` and startup folder copies |
| T1053.005 | Scheduled Task/Job: Scheduled Task | `SystemHelper` (logon) and `SystemHelperPeriodic` (30-minute) tasks |
| T1543.003 | Create or Modify System Process: Windows Service | `SystemHelper` service with automatic start |
| T1091 | Replication Through Removable Media | `autorun.inf` pointing to `SystemHelper.py` on USB drives |
| T1102 | Web Service | Telegram Bot API and OpenRouter API used for C2 and planning |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS to Telegram and OpenRouter endpoints |
| T1562.001 | Impair Defenses: Disable or Modify Tools | `bypass_av()` runs `Set-MpPreference` to disable Defender |
| T1036 | Masquerading | Legitimate-sounding "SystemHelper" naming across all persistence |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Chrome `Login Data` extraction |
| T1046 | Network Service Discovery | nmap SMB scanning; Modbus port scanning |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | SMB-based lateral movement reconnaissance |
| T1486 | Data Encrypted for Impact | RSA-2048/AES-256 ransomware encrypting home directory |
| T1498 | Network Denial of Service | `start_ddos()` HTTP flood module |
| T1496 | Resource Hijacking | XMRig Monero mining |
| T0831 (ICS) | Manipulation of Control | `scada_attack()` framework targeting Modbus (stub/external module) |

## Impact Assessment

**Breadth:** No confirmed victims reported by Unit 42 or secondary sources. The operator (@Xakmee) appears to be a single Russian-speaking individual experimenting with AI-augmented tooling. The Telegram bot and channel are publicly identifiable.

**Depth:** The functional modules (ransomware, credential theft, Defender evasion, persistence) are operational and capable of causing significant damage on a compromised Windows host. However, approximately two-thirds of the codebase consists of stubs, placeholder logic, or LLM-deferred functions that do not execute independently.

**SCADA/ICS risk:** The `scada_attack()` function is a framework stub that calls an unrecovered external module. No ICS protocol libraries were found in the samples. No ICS victims have been identified. The concern is contextual: CISA advisory AA26-231A (2026-08-19) documents active use of AI-generated exploitation scripts targeting Siemens S7 PLCs, suggesting this class of AI-augmented ICS targeting is an emerging trend.

**Stealth:** Moderate. The use of Telegram as C2 blends with legitimate traffic, but the 300-second autopilot polling and dual-API pattern (Telegram + OpenRouter from the same host) are distinctive network signatures.

## Detection & Remediation

### Immediate Detection

```powershell
# Check for SystemHelper persistence artifacts
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "SystemHelper" -ErrorAction SilentlyContinue

# Check for scheduled tasks
Get-ScheduledTask | Where-Object { $_.TaskName -match "SystemHelper" }

# Check for SystemHelper service
Get-Service -Name "SystemHelper" -ErrorAction SilentlyContinue

# Check for RAT files in System32
Get-ChildItem -Path "$env:SystemRoot\System32\SystemHelper*" -ErrorAction SilentlyContinue
Get-ChildItem -Path "$env:SystemRoot\System32\drivers\SystemHelper*" -ErrorAction SilentlyContinue

# Check for .encrypted files (ransomware activity)
Get-ChildItem -Path $env:USERPROFILE -Recurse -Filter "*.encrypted" -ErrorAction SilentlyContinue | Select-Object -First 10

# Check for key.enc ransom artifact
Get-ChildItem -Path $env:USERPROFILE -Recurse -Filter "key.enc" -ErrorAction SilentlyContinue

# Network: check for recent connections to Telegram API from Python
Get-NetTCPConnection | Where-Object { $_.OwningProcess -in (Get-Process python*, NeuralOverride -ErrorAction SilentlyContinue).Id }
```

### Remediation

1. **Isolate** the affected host from the network immediately to stop C2 and lateral movement
2. **Remove persistence:** Delete the `SystemHelper` Run key, scheduled tasks, service, and all copies in System32/drivers/Temp/Tasks/startup
3. **Kill processes:** Terminate any `python.exe`, `NeuralOverride.exe`, or `SystemHelper.exe` processes
4. **Remove USB artifacts:** Check all connected removable drives for `autorun.inf` and `SystemHelper.py`
5. **Re-enable Defender:** Reset all `Set-MpPreference` values to defaults; run a full scan
6. **Rotate credentials:** Reset all Chrome-stored passwords; rotate any credentials accessible from the host
7. **Ransomware recovery:** If `key.enc` is present and the RSA private key was not exfiltrated, standard decryption is not possible without it. Restore from backups.
8. **Check for XMRig:** Search for running mining processes and remove any dropped XMRig binaries
9. **Network forensics:** Review proxy/firewall logs for connections to `api.telegram[.]org` and `openrouter[.]ai` from the same host, especially from Python processes

### Long-Term Hardening

- Block or alert on outbound connections to `api.telegram[.]org` from non-approved applications (allowlist Telegram Desktop only)
- Monitor for `openrouter[.]ai` and similar LLM API endpoints from endpoints that should not be running AI tools
- Implement application whitelisting to prevent unauthorized Python execution
- Disable USB autorun via Group Policy
- Enable PowerShell Script Block Logging and Constrained Language Mode
- For ICS/SCADA environments: segment OT networks, monitor for Modbus scanning from IT hosts, and follow CISA AA26-231A guidance for Siemens S7 protections

## Detection Rules

The following rules detect Neural Override RAT activity across process creation, persistence, network C2, and file-system indicators. The Telegram Bot API patterns are specific to the known bot ID but also include generic patterns for broader coverage. Network rules may generate false positives in environments with legitimate Telegram bot integrations.

### Sigma: Neural Override RAT Python Script Execution

compile: convert --without-pipeline OK | confidence: high

```yaml
title: Neural Override RAT Python Script Execution
id: a3f7c812-9e4d-4b1a-8c5f-2d6e0f8a1b3c
status: experimental
description: >
    Detects execution of Python scripts associated with the Neural Override RAT
    family, including the main payload scripts and the persistence name
    SystemHelper. Covers both direct Python interpreter invocation and
    PyInstaller-compiled executables.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1059.006
logsource:
    category: process_creation
    product: windows
detection:
    selection_python_scripts:
        CommandLine|contains:
            - 'neural_override'
            - 'scada_commander.py'
            - 'SystemHelper.py'
    selection_exe:
        Image|endswith:
            - '\NeuralOverride.exe'
            - '\SystemHelper.exe'
    condition: selection_python_scripts or selection_exe
falsepositives:
    - Legitimate software named SystemHelper (verify publisher and file hash)
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0. Fields: CommandLine (process_creation, standard Sysmon EID 1 / Windows 4688), Image (standard). Values are real (not defanged). Tags: T1059.006 = Python execution, matches the RAT's execution vector. No tactic tags per convention. FP note: SystemHelper is a generic name; hash correlation recommended in production. -->

### Sigma: Neural Override RAT Registry Persistence

compile: convert --without-pipeline OK | confidence: high

```yaml
title: Neural Override RAT Registry Persistence via SystemHelper
id: b4e8d923-0f5e-5c2b-9d6a-3e7f1a9b2c4d
status: experimental
description: >
    Detects the Neural Override RAT creating its persistence registry key
    under HKCU Run with the value name SystemHelper. The RAT installs this
    key to survive reboots and maintain access.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|endswith: '\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper'
    condition: selection
falsepositives:
    - Legitimate application using the exact registry value name SystemHelper
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0. Field: TargetObject (registry_set, Sysmon EID 13). Value is the exact registry path from the Unit 42 report. No defanging (registry paths are not network indicators). -->

### Sigma: Neural Override RAT Scheduled Task Creation

compile: convert --without-pipeline OK | confidence: high

```yaml
title: Neural Override RAT Scheduled Task Creation
id: c5f9ea34-1a6f-6d3c-ae7b-4f8a2b0c3d5e
status: experimental
description: >
    Detects creation of scheduled tasks matching the Neural Override RAT
    persistence pattern. The RAT creates tasks named SystemHelper (logon
    trigger) and SystemHelperPeriodic (every 30 minutes) to maintain
    persistence.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_schtasks:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains:
            - 'SystemHelper'
    selection_taskname:
        CommandLine|contains:
            - 'SystemHelperPeriodic'
    condition: selection_schtasks or selection_taskname
falsepositives:
    - Legitimate IT administration tools creating tasks with similar names
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0. Fields: Image, CommandLine (process_creation). Task names from Unit 42 report. selection_schtasks requires schtasks.exe AND SystemHelper in cmdline. selection_taskname catches the unique 30-minute periodic task name regardless of binary. -->

### Sigma: Neural Override RAT Telegram C2 Network Connection

compile: convert --without-pipeline OK | confidence: medium

```yaml
title: Neural Override RAT Telegram and OpenRouter C2 Communication
id: d6a0fb45-2b7a-7e4d-bf8c-5a9b3c1d4e6f
status: experimental
description: >
    Detects a process making outbound connections to both api.telegram.org
    and openrouter.ai, which is a hallmark of the Neural Override RAT that
    uses Telegram for C2 and OpenRouter LLM for autonomous attack planning.
    This rule detects the Telegram API connection; pair with DNS query
    monitoring for openrouter.ai from the same host.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1071.001
    - attack.t1102
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        DestinationHostname|endswith:
            - 'api.telegram.org'
    filter_known_bots:
        Image|endswith:
            - '\Telegram.exe'
            - '\Teams.exe'
    condition: selection and not filter_known_bots
falsepositives:
    - Legitimate Telegram bot integrations running on servers
    - Custom monitoring scripts that use Telegram for notifications
level: medium
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0. Field: DestinationHostname (network_connection, Sysmon EID 3). Values are real (not defanged) per logsource-encoding.md. Filter excludes legitimate Telegram Desktop. Medium level because Telegram API access from non-Telegram processes is suspicious but has legitimate uses. -->

### Sigma: Neural Override RAT Defender Evasion

compile: convert --without-pipeline OK | confidence: high

```yaml
title: Neural Override RAT Windows Defender Evasion via Set-MpPreference
id: e7b1ac56-3c8b-8f5e-ca9d-6b0c4d2e5f7a
status: experimental
description: >
    Detects PowerShell commands used by the Neural Override RAT to disable
    Windows Defender protections. The RAT's bypass_av() function runs
    multiple Set-MpPreference commands to impair real-time monitoring,
    behavior monitoring, and other security features.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1562.001
logsource:
    category: ps_script
    product: windows
detection:
    selection:
        ScriptBlockText|contains|all:
            - 'Set-MpPreference'
            - 'Disable'
    filter_admin:
        ScriptBlockText|contains:
            - '#Requires -RunAsAdministrator'
    condition: selection and not filter_admin
falsepositives:
    - Legitimate IT administration disabling Defender for software installation
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0. Field: ScriptBlockText (ps_script, PowerShell Script Block Logging EID 4104). Matches Set-MpPreference with any Disable parameter. Filter excludes scripts with explicit admin requirement comment, reducing noise from managed IT scripts. -->

### Sigma: Neural Override RAT Ransomware File Encryption

compile: convert --without-pipeline OK | confidence: high

```yaml
title: Neural Override RAT Ransomware File Encryption Activity
id: f8c2bd67-4d9c-9a6f-db0e-7c1d5e3f6a8b
status: experimental
description: >
    Detects file creation events with the .encrypted extension in user home
    directories, consistent with the Neural Override RAT ransomware module
    that encrypts files using RSA-2048 wrapped AES-256 and appends
    .encrypted to filenames. Also detects the key.enc ransom artifact.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1486
logsource:
    category: file_event
    product: windows
detection:
    selection_encrypted:
        TargetFilename|endswith: '.encrypted'
    selection_keyfile:
        TargetFilename|endswith: '\key.enc'
    condition: selection_encrypted or selection_keyfile
falsepositives:
    - Legitimate encryption tools that use the .encrypted extension
    - Backup software creating encrypted archives
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk exit 0. Field: TargetFilename (file_event, Sysmon EID 11). The .encrypted extension is generic; production deployment should add volume/rate thresholds. key.enc is the specific ransom artifact. -->

### YARA: Neural Override RAT Python Script Detection

compile: yarac exit 0 | confidence: high

```yara
rule Malware_NeuralOverride_RAT_Python_Script
{
    meta:
        description = "Detects Neural Override RAT Python source or compiled bytecode via characteristic function names, Telegram bot patterns, and AI-planning strings"
        author = "Actioner"
        date = "2026-12-04"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash = "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0"
        hash = "7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e"
        hash = "e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9"
        severity = "critical"
        tlp = "WHITE"

    strings:
        $fn1 = "autopilot_loop" ascii
        $fn2 = "execute_plan" ascii
        $fn3 = "handle_command" ascii
        $fn4 = "analyze_and_act" ascii
        $fn5 = "ask_ai" ascii
        $fn6 = "evolve_bot" ascii
        $fn7 = "start_ransomware" ascii
        $fn8 = "install_persistence" ascii
        $fn9 = "get_chrome_passwords" ascii
        $fn10 = "bypass_av" ascii
        $fn11 = "start_ddos" ascii
        $fn12 = "scada_attack" ascii
        $fn13 = "polymorph_virus" ascii
        $fn14 = "spread" ascii
        $fn15 = "start_miner" ascii

        $tg1 = "api.telegram.org" ascii wide
        $tg2 = "7122631458" ascii wide
        $tg3 = "Skibidi_16_bot" ascii wide
        $tg4 = "5841362765" ascii wide

        $ai1 = "openrouter.ai/api/v1/chat/completions" ascii wide
        $ai2 = "Neural Override" ascii wide nocase
        $ai3 = "DialoGPT-medium" ascii wide
        $ai4 = "init_local_ai" ascii

        $pers1 = "SystemHelper" ascii wide
        $pers2 = "scada_commander.py" ascii wide

    condition:
        filesize < 250MB and
        (
            (4 of ($fn*)) or
            (2 of ($tg*) and 1 of ($fn*)) or
            (1 of ($ai*) and 2 of ($fn*)) or
            (2 of ($tg*) and 1 of ($ai*)) or
            ($ai2 and 2 of ($fn*)) or
            (1 of ($pers*) and 2 of ($tg*) and 1 of ($fn*))
        )
}
```

<!-- audit: yarac exit 0. String categories: $fn* = RAT function names (from Unit 42 source analysis), $tg* = Telegram bot indicators (bot ID, name, operator chat ID), $ai* = LLM integration indicators, $pers* = persistence naming. Condition requires multiple category matches to reduce FP. 250MB cap accommodates PyInstaller builds. All string values from Unit 42 report. -->

### YARA: Neural Override RAT PyInstaller PE Binary

compile: yarac exit 0 | confidence: high

```yara
rule Malware_NeuralOverride_RAT_PE_PyInstaller
{
    meta:
        description = "Detects Neural Override RAT PyInstaller-compiled Windows executable via embedded Python strings and RAT-specific indicators"
        author = "Actioner"
        date = "2026-12-04"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash = "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d"
        severity = "critical"
        tlp = "WHITE"

    strings:
        $mz = { 4D 5A }
        $pyinst1 = "PyInstaller" ascii
        $pyinst2 = "pyi_rth" ascii

        $rat1 = "neural_override" ascii nocase
        $rat2 = "NeuralOverride" ascii
        $rat3 = "autopilot_loop" ascii
        $rat4 = "scada_attack" ascii
        $rat5 = "start_ransomware" ascii
        $rat6 = "bypass_av" ascii
        $rat7 = "get_chrome_passwords" ascii

        $tg1 = "api.telegram.org" ascii
        $tg2 = "7122631458" ascii

        $pers1 = "SystemHelper" ascii

    condition:
        $mz at 0 and
        filesize > 10MB and filesize < 300MB and
        1 of ($pyinst*) and
        (
            (2 of ($rat*) and 1 of ($tg*)) or
            ($rat1 and $pers1) or
            ($rat2 and $pers1)
        )
}
```

<!-- audit: yarac exit 0. PE header check at offset 0. Size range 10-300MB targets PyInstaller bundles (known sample is 214MB). Requires PyInstaller marker plus RAT-specific strings combined with Telegram or persistence indicators. -->

### YARA: Neural Override RAT Persistence Script

compile: yarac exit 0 | confidence: high

```yara
rule Malware_NeuralOverride_RAT_Persistence_Artifact
{
    meta:
        description = "Detects Neural Override RAT persistence scripts by matching SystemHelper naming combined with Telegram bot and AI-planning indicators"
        author = "Actioner"
        date = "2026-12-04"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        severity = "high"
        tlp = "WHITE"

    strings:
        $name1 = "SystemHelper.py" ascii wide fullword
        $name2 = "SystemHelper.exe" ascii wide fullword
        $name3 = "SystemHelper_backup.py" ascii wide fullword

        $tg1 = "api.telegram.org" ascii wide
        $tg2 = "bot" ascii wide
        $tg3 = "sendMessage" ascii wide

        $pers1 = "CurrentVersion\\Run" ascii wide
        $pers2 = "schtasks" ascii wide nocase
        $pers3 = "shell:startup" ascii wide nocase

    condition:
        filesize < 500KB and
        1 of ($name*) and
        1 of ($tg*) and
        1 of ($pers*)
}
```

<!-- audit: yarac exit 0. Targets the lighter Python source/bytecode persistence scripts (< 500KB). Requires the specific SystemHelper naming plus Telegram bot communication plus persistence mechanism strings. Three-category AND reduces FP from benign Telegram bots or scripts with similar names. -->

### Snort: Neural Override RAT Telegram Bot API C2

compile: snort -c ... -T exit 0 | confidence: high

```
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - Neural Override RAT Telegram Bot API C2 sendMessage"; flow:established,to_server; content:"/bot"; http_uri; content:"/sendMessage"; http_uri; content:"api.telegram.org"; http_header; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created 2026-12-04; sid:2100201; rev:1;)

alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - Neural Override RAT Telegram Bot API getUpdates Polling"; flow:established,to_server; content:"/bot"; http_uri; content:"/getUpdates"; http_uri; content:"api.telegram.org"; http_header; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created 2026-12-04; sid:2100202; rev:1;)

alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - Neural Override RAT OpenRouter LLM API Request"; flow:established,to_server; content:"/api/v1/chat/completions"; http_uri; content:"openrouter.ai"; http_header; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created 2026-12-04; sid:2100203; rev:1;)

alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - Neural Override RAT Telegram Bot Token 7122631458 in URI"; flow:established,to_server; content:"/bot7122631458"; http_uri; content:"api.telegram.org"; http_header; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created 2026-12-04; sid:2100204; rev:1;)
```

<!-- audit: snort -c /etc/snort/snort.conf -T with include exit 0 (Snort 2.9.20). Protocol: tcp (Snort 2 does not support http as protocol). Buffers: http_uri and http_header (Snort 2 sticky buffers). SID 2100201-2100204 unique. Rules 2100201-2100202 detect generic Telegram bot C2 patterns; 2100203 detects OpenRouter LLM API; 2100204 is IOC-specific to the known bot token. All values real (not defanged) per logsource-encoding.md. FP: legitimate Telegram bot traffic will match 2100201-2100202; use 2100204 for high-confidence alerting. -->

### Suricata: Neural Override RAT Telegram and OpenRouter C2

compile: suricata -T exit 0 | confidence: high

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Telegram Bot API sendMessage C2"; flow:established,to_server; http.host; content:"api.telegram.org"; http.uri; content:"/bot"; content:"/sendMessage"; distance:0; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-04; sid:2100301; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Telegram Bot API getUpdates Polling"; flow:established,to_server; http.host; content:"api.telegram.org"; http.uri; content:"/bot"; content:"/getUpdates"; distance:0; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-04; sid:2100302; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT OpenRouter LLM API Request"; flow:established,to_server; http.host; content:"openrouter.ai"; http.uri; content:"/api/v1/chat/completions"; fast_pattern; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-04; sid:2100303; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Telegram Bot Token 7122631458 in URI"; flow:established,to_server; http.host; content:"api.telegram.org"; http.uri; content:"/bot7122631458"; fast_pattern; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-04; sid:2100304; rev:1;)

alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT TLS SNI to Telegram API"; flow:established,to_server; tls.sni; content:"api.telegram.org"; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-04; sid:2100305; rev:1;)
```

<!-- audit: suricata -T -S file -l /tmp exit 0 (Suricata 7.0.3). Dot-notation sticky buffers (http.host, http.uri, tls.sni). SID 2100301-2100305 unique. Rule 2100305 catches TLS-encrypted Telegram API traffic via SNI inspection. All content values are real (not defanged). FP: legitimate Telegram bot traffic on SID 2100301-2100302, 2100305; SID 2100304 is IOC-specific. -->

## Lessons Learned

1. **AI-augmented malware is real but overstated.** Neural Override demonstrates that threat actors are integrating LLMs into RAT operational loops, but the current implementation is primitive: approximately two-thirds of the code is non-functional, the LLM-generated plans are executed without validation, and the self-modification capability (`evolve_bot`) is unreliable. The threat is not the AI sophistication — it is the lowered barrier to entry for less-skilled operators who can now generate attack playbooks programmatically.

2. **Telegram as C2 is a persistent detection challenge.** The use of a legitimate, encrypted messaging platform for C2 makes network-level detection dependent on identifying the dual-API pattern (Telegram + LLM endpoint) or the specific bot token. Organizations should inventory and monitor all non-human Telegram API access from endpoints.

3. **SCADA/ICS stubs signal intent over capability.** The `scada_attack` framework and missing `scada_commander.py` module represent aspirational rather than operational ICS capability. However, combined with CISA AA26-231A documenting active AI-generated PLC exploitation in the wild, this signals a convergence trend that ICS/OT defenders should monitor.

4. **Rapid iteration outpaces detection.** Six builds in approximately one month, with capability expansion from 8 to 92 command tokens, demonstrates that AI-assisted development accelerates malware evolution even when most generated code is non-functional. Detection engineering must track the stable artifacts (persistence names, C2 patterns, bot tokens) rather than volatile code structure.

## Sources

- [Palo Alto Unit 42: Neural Override AI Telegram RAT](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) — primary technical analysis with file hashes, C2 indicators, function names, and build history
- [Cloud Security Alliance: Neural Override and CyberAv3ngers Research Note](https://labs.cloudsecurityalliance.org/research/csa-research-note-neural-override-ai-rat-ics-targeting-20261/) — contextual analysis linking Neural Override to CISA AA26-231A and ICS targeting trends
- [Brandefense: Neural Override RAT Capabilities](https://brandefense.io/security-news/neural-override-rat-capabilities-scada-limits/) — secondary analysis of RAT capabilities and SCADA limitations
- [SecurityOnline: Neural Override RAT AI Telegram](https://securityonline.info/neural-override-rat-ai-telegram/) — detection guidance and behavioral indicators
- [Unit 42 on X (Twitter)](https://x.com/Unit42_Intel/status/2099992746731688086) — initial disclosure announcement

---
*Report generated by Actioner*
