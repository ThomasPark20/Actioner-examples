# Technical Analysis Report: Neural Override RAT (2026-12-05)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-05
Version: FINAL

## Executive Summary

Neural Override is a Python-based Windows remote access trojan (RAT) that uses Telegram for command-and-control (C2) and integrates a large language model (LLM) via OpenRouter to autonomously plan its next actions on infected hosts. Unit 42 (Palo Alto Networks) tracked six builds over a one-month development window (July--August 2026), observing the malware grow from an 8-command Telegram bot to a framework claiming 61+ capabilities, including working ransomware (RSA-2048 + AES), Chrome credential theft, Windows Defender evasion, DDoS, cryptocurrency mining, SMB lateral movement, and a SCADA attack stub that calls an external `scada_commander.py` module (not recovered in the wild). The rapid capability expansion -- 19 to 61 functions in under 24 hours -- suggests AI-assisted code generation. Roughly 27 of the 61 claimed v9 functions are stubs, and 13 delegate work to the LLM at runtime. No confirmed ICS victims have been identified. The operator's Telegram bot token and OpenRouter API key were not rotated across builds, providing stable network-level detection opportunities. CISA advisory AA26-231A covers related AI-generated S7comm tooling.

## Background: Telegram-Based Python RATs and AI-Assisted Malware

Telegram-based RATs have proliferated as a low-barrier C2 channel, leveraging the platform's encrypted API and bot ecosystem to avoid standing up dedicated infrastructure. Neural Override represents an evolution in this space: it integrates an LLM autopilot that can collect host telemetry, formulate an attack plan in JSON, and execute it through the same command dispatcher used by the human operator. The malware is Windows-focused and distributed as Python scripts (.py/.pyc) or a PyInstaller-packed executable. The operator appears to be a Russian-speaking individual (handle `@Xakmee`, bot display name "Pomoshnik" / helper), though firm attribution is not established. The "Skibidi" meme reference in the bot name and the prevalence of placeholder values suggest a hobbyist or low-sophistication origin, though the working ransomware and credential theft capabilities present real risk.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-07-08 | Build 1: Basic 8-command Telegram bot (SHA256: `7eb8b6b1...`) |
| 2026-08-03 | Build 2: OpenRouter AI integration, autopilot loop, 19 capabilities (`neural_override_v3.py`) |
| 2026-08-04 | Build 3: Capability jump to 61 functions in v9.2/v9.3 source (SHA256: `cee0bc69...`) |
| 2026-08-04 | Build 4: Largest compiled build, v9 feature set (SHA256: `fb9abe62...`) |
| 2026-08-04 | Build 5: PyInstaller PE executable `NeuralOverride.exe`, 92 command tokens (SHA256: `bfaa12c5...`) |
| 2026-08-08 | Build 6: Rollback to v3 feature set (SHA256: `5138f443...`) |
| 2026-09-15 | Related GitHub file observed |
| 2026-12-02 | Unit 42 publishes primary technical analysis |

## Root Cause: Telegram Bot C2 with LLM Autopilot

The initial access vector is not documented in the Unit 42 analysis. The RAT is delivered as a Python script or PyInstaller executable. Once running, it registers with the operator's Telegram bot (`@Skibidi_16_bot`, Bot ID `7122631458`) and begins accepting commands. The autopilot thread independently queries OpenRouter's free-tier LLM every 300 seconds with host telemetry, requesting an "optimal action plan for maximum damage/control" in a Ukrainian-language prompt.

## Technical Analysis of the Malicious Payload

### 1. Telegram C2 and Command Dispatch

The RAT uses the Telegram Bot API for bidirectional C2. The operator sends commands through the bot (handle `@Skibidi_16_bot`), and responses/exfiltrated data flow back via `sendMessage`. A webhook through `manybot[.]io` provides a secondary channel alongside the bot's own polling loop. The `handle_command()` dispatcher processes both manual operator commands and LLM-generated plan steps identically.

**Key identifiers:**
- Bot token prefix: `7122631458:AAG9EWA4...`
- Operator CHAT_ID: `5841362765`
- Operator handle: `@Xakmee` (display name: XD)
- Linked channel: `@Vsom_Cheat_Crark_Meln`

### 2. LLM Autopilot and Self-Modification

The `autopilot_loop()` function runs every 300 seconds, collecting hostname, OS version, IP address, running processes, and disk usage. This telemetry is sent to OpenRouter (`openrouter[.]ai/api/v1/chat/completions`) using the `openrouter/free` model with a Ukrainian-language system prompt. The model returns a JSON action plan, and `execute_plan()` runs each step through the command dispatcher.

**AI components:**
- LLM endpoint: `openrouter[.]ai/api/v1/chat/completions`
- LLM API key prefix: `sk-or-v1-d72076961...`
- LLM account ID: `user_3CD8sdjJ7nNeLOGEDUrLU8B52WF`
- Local fallback: `microsoft/DialoGPT-medium`
- `ask_ai()` caches responses by MD5 hash
- `evolve_bot()` sends its own source code (first 8,000 chars) to the LLM and overwrites itself with the response

### 3. C2 Infrastructure

- **Primary C2:** Telegram Bot API (`api[.]telegram[.]org`)
- **LLM planning:** OpenRouter API (`openrouter[.]ai`)
- **Webhook:** `manybot[.]io` (consumer bot-builder platform)
- **Placeholder domain:** `your-c2[.]com` (BIOS-infection function -- non-functional)
- **Monero address:** present but truncated, non-functional

The shared bot token and operator chat ID across all six builds provide stable indicators. No credential rotation was observed.

### 4. Platform-Specific Behavior

#### Windows

**Persistence (multiple mechanisms):**
- Registry Run key: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper` pointing to `SystemHelper.py` or `SystemHelper.exe`
- Scheduled tasks: `SystemHelper` (logon trigger) and `SystemHelperPeriodic` (30-minute interval)
- Windows service: `SystemHelper` (automatic start)
- Startup folder: copies `SystemHelper.py` and `SystemHelper.exe` to `shell:startup`
- System copies: `%SystemRoot%\System32\drivers\`, `%SystemRoot%\Temp\`, `%SystemRoot%\System32\Tasks\`
- Self-restore backup: `SystemHelper_backup.py` in `%TEMP%`
- USB spreading: drops `autorun.inf` pointing to `SystemHelper.py`

**Ransomware:**
- Generates RSA-2048 key pair and 256-bit AES key
- OAEP key wrapping, PKCS7 padding
- Targets `.db`, `.docx`, `.jpg`, `.pdf`, `.png`, `.pptx`, `.py`, `.txt`, `.xlsx`, `.zip` in user home directory
- Renames files with `.encrypted` extension
- Writes `key.enc` (wrapped AES key)

**Credential theft:**
- Reads Chrome `Login Data` database (`origin_url`, `username_value`, `password_value`)
- Exfiltrates encrypted blobs without DPAPI decryption

**Defender evasion:**
- Nine `Set-MpPreference` invocations disabling: RealTimeMonitoring, BehaviorMonitoring, IOAVProtection, IntrusionPreventionSystem, and others
- Registry entries suppressing notification UI

**Network capabilities:**
- DDoS via `start_ddos()`
- XMRig Monero mining via `start_miner()`
- SMB lateral movement/discovery via `spread()`
- Network scanning (nmap-based) targeting `192.168.1[.]0/24` (placeholder)

**SCADA:**
- `scada_attack()` calls external `scada_commander.py --command shutdown`
- Protocol-level module not recovered; no confirmed ICS victims
- Menu entry and function present but the operational ICS code is unknown

### 5. Anti-Forensics / Evasion Techniques

- Self-modifying code via `evolve_bot()` -- sends source to LLM for rewriting
- `polymorph_virus()` function name suggests polymorphic capabilities (implementation unclear)
- Duplicate stdlib imports (socket, json, re, hashlib, random) -- artifact of LLM-generated code
- Multiple persistence mechanisms with self-restore backup
- Defender disabling via PowerShell and registry
- Approximately 27 of 61 functions are stubs (send status message or return), and ~13 delegate to the LLM at runtime, complicating static analysis

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

### File System

| Platform | Path / Filename | Hash (SHA256) | Description |
|----------|----------------|---------------|-------------|
| Windows | neural_override_v3.py | `e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9` | Build 2: v3 with AI autopilot, 19 capabilities (.pyc) |
| Windows | neural_override_v9.2.py / v9.3.py | `cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0` | Build 3: 61 functions, source (.py) |
| Windows | neural_override_v9.py | `fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1` | Build 4: largest compiled build (.pyc) |
| Windows | NeuralOverride.exe | `bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d` | Build 5: PyInstaller PE, 92 command tokens |
| Windows | (unnamed .pyc) | `7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e` | Build 1: basic 8-command bot |
| Windows | neural_override_v3.py | `5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657` | Build 6: rollback to v3 feature set (.pyc) |
| Windows | SystemHelper.py / SystemHelper.exe | -- | Persistence binary name |
| Windows | SystemHelper_backup.py | -- | Self-restore backup in %TEMP% |
| Windows | key.enc | -- | Wrapped AES key (ransomware artifact) |
| Windows | *.encrypted | -- | Ransomware-encrypted files |
| Windows | autorun.inf | -- | USB spreading artifact |
| Windows | scada_commander.py | -- | External SCADA module (not recovered) |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | api[.]telegram[.]org | C2 communication (Telegram Bot API) |
| Domain | openrouter[.]ai | LLM autopilot queries |
| Domain | manybot[.]io | Telegram webhook relay |
| Domain | your-c2[.]com | Placeholder domain in BIOS-infection stub (non-functional) |
| Telegram Bot | @Skibidi_16_bot (ID: 7122631458) | C2 bot handle |
| Telegram User | @Xakmee (CHAT_ID: 5841362765) | Operator account |
| Telegram Channel | @Vsom_Cheat_Crark_Meln | Linked channel (no visible posts) |
| API Key | sk-or-v1-d72076961... (truncated) | OpenRouter LLM API key |
| LLM Account | user_3CD8sdjJ7nNeLOGEDUrLU8B52WF | OpenRouter account ID |

### Behavioral

- Python process making outbound connections to both `api[.]telegram[.]org` and `openrouter[.]ai` -- on most endpoints and OT/SCADA networks, this combination from a single process is anomalous
- Registry value `SystemHelper` created under `HKCU\...\Run` pointing to `.py` or `.exe`
- Scheduled tasks named `SystemHelper` and `SystemHelperPeriodic`
- Nine `Set-MpPreference` calls with `-Disable` flags in rapid succession
- 300-second beacon interval to OpenRouter API (autopilot cycle)
- Chrome `Login Data` SQLite database access from a Python process
- Files renamed with `.encrypted` extension and `key.enc` written to disk

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1059.006 | Python | RAT written in Python; all builds are .py/.pyc or PyInstaller-packed Python |
| T1102.002 | Bidirectional Communication (Web Service) | Telegram Bot API used for bidirectional C2 |
| T1071.001 | Web Protocols | HTTPS to Telegram and OpenRouter APIs |
| T1547.001 | Registry Run Keys / Startup Folder | SystemHelper added to HKCU Run key and startup folder |
| T1053.005 | Scheduled Task | SystemHelper and SystemHelperPeriodic scheduled tasks |
| T1543.003 | Windows Service | SystemHelper registered as automatic-start service |
| T1486 | Data Encrypted for Impact | RSA-2048 + AES ransomware targeting user files |
| T1555.003 | Credentials from Web Browsers | Chrome Login Data database exfiltration |
| T1562.001 | Disable or Modify Tools | Nine Set-MpPreference commands disabling Defender |
| T1498 | Network Denial of Service | start_ddos() function |
| T1496 | Resource Hijacking | XMRig Monero cryptocurrency miner |
| T1046 | Network Service Discovery | nmap-based scanning of local subnet |
| T1021.002 | SMB/Windows Admin Shares | SMB lateral movement via spread() |
| T1091 | Replication Through Removable Media | autorun.inf + SystemHelper.py on USB drives |
| T1027 | Obfuscated Files or Information | polymorph_virus() function; LLM-based source rewriting |
| T1105 | Ingress Tool Transfer | Download of XMRig and other tools |

## Impact Assessment

Neural Override's confirmed working capabilities (ransomware, credential theft, Defender evasion, DDoS, mining) make it a credible threat despite its hobbyist origins. The SCADA attack surface is unproven -- the protocol module was not recovered and no ICS victims have been identified. The LLM autopilot represents an emerging threat model: autonomous decision-making that adapts to the target environment without operator interaction. The lack of credential rotation across builds suggests operational immaturity but also provides stable detection opportunities. The PyInstaller-packed executable (Build 5, 214 MB) is the most deployment-ready variant.

## Detection & Remediation

### Immediate Detection

- Hunt for Python processes making outbound connections to `api[.]telegram[.]org` and/or `openrouter[.]ai`
- Search for registry key `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper`
- Search for scheduled tasks named `SystemHelper` or `SystemHelperPeriodic`
- Search for files named `neural_override*.py`, `SystemHelper.py`, `SystemHelper.exe`, `NeuralOverride.exe`
- Hash scan for the six known SHA256 values listed above
- Check for Chrome Login Data access from non-browser processes
- Check for `Set-MpPreference -Disable*` in PowerShell logs

### Remediation

1. **Contain:** Isolate affected hosts; block `api[.]telegram[.]org`, `openrouter[.]ai`, and `manybot[.]io` at the proxy/firewall for non-approved processes
2. **Eradicate:** Remove `SystemHelper` from registry Run keys, scheduled tasks, services, and startup folder; delete `SystemHelper.py`, `SystemHelper.exe`, `SystemHelper_backup.py`, and `NeuralOverride.exe`; remove copies from `%SystemRoot%\System32\drivers\`, `%SystemRoot%\Temp\`, `%SystemRoot%\System32\Tasks\`
3. **Recover:** Re-enable Windows Defender settings; restore ransomware-encrypted files from backup (AES key in `key.enc` may allow decryption if RSA private key is recovered)
4. **Rotate:** Reset all Chrome-stored credentials; revoke any tokens or sessions that may have been exposed

### Long-Term Hardening

- Application allowlisting to prevent unauthorized Python execution on endpoints and OT networks
- Monitor for outbound connections to messaging platform APIs (Telegram, Discord, Slack) from non-approved applications
- Restrict PowerShell execution policy and monitor `Set-MpPreference` invocations
- Disable AutoRun/AutoPlay to prevent USB-based spreading
- Network segmentation between IT and OT/SCADA environments
- Monitor for LLM API calls from endpoints that should not be making them

## Detection Rules

These detections target Neural Override RAT's distinctive artifacts: Telegram C2 with the specific bot token (7122631458), SystemHelper persistence, Defender evasion narrowed to Python parents, and file-level strings. Five rules are PoC/advisory-specific; two TTP-altitude rules (DNS queries, Python-to-Telegram) provide broader coverage at medium confidence. Two OpenRouter-only rules were dropped (no Neural Override-specific content). Snort/Suricata network rules require TLS inspection since Telegram uses HTTPS. Compiles does not equal fires -- verify in your pipeline with the target telemetry.

### Sigma: Telegram or OpenRouter DNS Query from Non-Browser Process (TTP)

Detects DNS queries to Telegram API or OpenRouter domains from non-browser, non-Telegram-desktop processes (OR logic -- either domain triggers). TTP-altitude rule; pair with the bot-token network rules for specific attribution.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check exit 0 (MITRE ATT&CK data fetch 403 — environment network issue, not a rule defect); splunk convert exit 0; log_scale convert exit 0. TTP altitude: fires on either domain from any non-excluded process, so confidence capped at medium. Added Telegram.exe to filter per critic. Revision: relabeled from specific to TTP; fixed section header/YAML title mismatch; fixed description (was "both", logic is OR); added Telegram.exe filter. -->
```yaml
title: Telegram or OpenRouter DNS Query from Non-Browser Process
id: 8a3f7e21-b4c9-4d6e-a1f8-3c5d2e9b0a74
status: experimental
description: >
    Detects a non-browser process making DNS queries to api.telegram.org or
    openrouter.ai. Either domain from an unexpected process is suspicious.
    TTP-altitude rule — pair with the bot-token network rules for Neural Override
    attribution.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/05
tags:
    - attack.t1102.002
    - attack.t1071.001
logsource:
    category: dns_query
    product: windows
detection:
    selection:
        QueryName|endswith:
            - '.telegram.org'
            - '.openrouter.ai'
    filter_browser:
        Image|endswith:
            - '\chrome.exe'
            - '\firefox.exe'
            - '\msedge.exe'
            - '\brave.exe'
    filter_telegram_desktop:
        Image|endswith: '\Telegram.exe'
    condition: selection and not filter_browser and not filter_telegram_desktop
falsepositives:
    - Legitimate Telegram desktop clients or bots running on the host
    - Developer tooling that queries OpenRouter API
level: medium
```

### Sigma: Neural Override RAT SystemHelper Registry Persistence

Detects the RAT installing persistence via a registry Run key named `SystemHelper` pointing to its Python or executable payload.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check failed (MITRE ATT&CK data fetch 403, environment issue); splunk convert exit 0; log_scale convert exit 0. High confidence — the specific combination of "SystemHelper" Run key name with SystemHelper.py/.exe payload path is distinctive to this malware family. -->
```yaml
title: Neural Override RAT SystemHelper Persistence via Registry Run Key
id: 2b4e8f13-c6d7-4a9e-b3f1-7d0e5c8a2b96
status: experimental
description: >
    Detects the Neural Override RAT installing persistence via a registry Run key
    named SystemHelper, pointing to SystemHelper.py or SystemHelper.exe.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/05
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|endswith: '\CurrentVersion\Run\SystemHelper'
        Details|contains:
            - 'SystemHelper.py'
            - 'SystemHelper.exe'
    condition: selection
falsepositives:
    - Unlikely; the combination of the SystemHelper name in a Run key with these specific filenames is distinctive
level: high
```

### Sigma: Neural Override RAT SystemHelper Scheduled Task Creation

Detects creation of scheduled tasks named SystemHelper or SystemHelperPeriodic via schtasks.exe.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check failed (MITRE ATT&CK data fetch 403, environment issue); splunk convert exit 0; log_scale convert exit 0. High confidence — scheduled task names are specific to this malware. -->
```yaml
title: Neural Override RAT SystemHelper Scheduled Task Creation
id: 3c5f9a24-d7e8-4b0f-c4a2-8e1f6d9b3c07
status: experimental
description: >
    Detects creation of scheduled tasks named SystemHelper or SystemHelperPeriodic
    consistent with Neural Override RAT persistence mechanism.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/05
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
            - 'SystemHelperPeriodic'
    selection_create:
        CommandLine|contains: '/create'
    condition: selection_schtasks and selection_create
falsepositives:
    - Legitimate software using SystemHelper as a task name
level: high
```

### Sigma: Disabling Windows Defender via Set-MpPreference from Python or SystemHelper

Detects Set-MpPreference Defender-disable commands spawned by a Python or SystemHelper parent process, narrowing the generic pattern to Neural Override's execution chain.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check exit 0 (MITRE ATT&CK data fetch 403 — environment issue); splunk convert exit 0; log_scale convert exit 0. Revision: critic flagged altitude mismatch — generic Defender-disable is TTP, used by dozens of families. Narrowed with ParentImage condition (Python/SystemHelper) to tie it to this RAT's execution chain. Downgraded from high to medium confidence because the parent filter is necessary but not conclusive. -->
```yaml
title: Disabling Windows Defender via Set-MpPreference from Python or SystemHelper
id: 4d6a0b35-e8f9-4c1a-d5b3-9f2a7e0c4d18
status: experimental
description: >
    Detects Set-MpPreference commands disabling Defender features when the parent
    process is Python or SystemHelper, consistent with Neural Override RAT's
    execution chain. The RAT issues nine Set-MpPreference invocations from Python.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/05
tags:
    - attack.t1562.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_cmd:
        CommandLine|contains|all:
            - 'Set-MpPreference'
            - '-Disable'
        CommandLine|contains:
            - 'RealtimeMonitoring'
            - 'BehaviorMonitoring'
            - 'IOAVProtection'
            - 'IntrusionPreventionSystem'
    selection_parent_python:
        ParentImage|endswith:
            - '\python.exe'
            - '\pythonw.exe'
            - '\python3.exe'
    selection_parent_helper:
        ParentImage|contains: 'SystemHelper'
    condition: selection_cmd and (selection_parent_python or selection_parent_helper)
falsepositives:
    - Python-based system administration scripts that legitimately manage Defender settings
level: medium
```

### Sigma: Python Process DNS Query to Telegram API (TTP)

Detects a Python process querying the Telegram API -- anomalous on most endpoints, especially OT/SCADA networks. TTP-altitude; fires on any Python-to-Telegram query, not Neural Override-specific.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check exit 0 (MITRE ATT&CK data fetch 403 — environment issue); splunk convert exit 0; log_scale convert exit 0. Revision: critic flagged altitude mismatch — fires on ANY Python querying Telegram, high FP from legitimate Python Telegram bots. Downgraded from high to medium; removed Neural Override prefix; relabeled as TTP. -->
```yaml
title: Python Process DNS Query to Telegram API
id: 5e7b1c46-f9a0-4d2b-e6c4-0a3b8f1d5e29
status: experimental
description: >
    Detects a Python process making DNS queries to api.telegram.org, consistent
    with Python-based Telegram RATs. TTP-altitude rule — fires on any Python
    process querying the Telegram API, which is anomalous on most endpoints and
    especially OT/SCADA networks.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/05
tags:
    - attack.t1102.002
    - attack.t1059.006
logsource:
    category: dns_query
    product: windows
detection:
    selection:
        Image|endswith:
            - '\python.exe'
            - '\pythonw.exe'
            - '\python3.exe'
        QueryName|contains: 'api.telegram.org'
    condition: selection
falsepositives:
    - Legitimate Python-based Telegram bots running on the host
    - Developer testing environments
level: medium
```

### Snort: Neural Override RAT Telegram Bot Token in HTTP Traffic

Detects HTTP traffic containing the Neural Override bot token (`7122631458`) destined for Telegram and referencing `sendMessage`. Requires TLS inspection/decryption -- Telegram API uses HTTPS exclusively.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -c /etc/snort/snort.conf -T exit 0. High confidence — the bot token is a specific, hardcoded identifier shared across all six builds. TLS caveat added per critic. -->
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - Neural Override RAT Telegram Bot API Communication"; flow:established,to_server; content:"api.telegram.org"; fast_pattern; content:"7122631458"; content:"sendMessage"; nocase; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; sid:2100101; rev:1;)
```

### Snort: OpenRouter LLM API Call — DROPPED
<!-- revision: Dropped per critic — fires on ANY OpenRouter API request with no Neural Override-specific content. Not salvageable at specific altitude. -->

### Suricata: Neural Override RAT Telegram Bot Token in HTTP

Detects HTTP requests to `api[.]telegram[.]org` containing the hardcoded bot token `7122631458` from any of the six builds. Requires TLS inspection/decryption -- Telegram API uses HTTPS exclusively.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T -S exit 0. High confidence — specific bot token in host+URI combination. TLS caveat added per critic. -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Telegram Bot Token in HTTP Request"; flow:established,to_server; http.host; content:"api.telegram.org"; http.uri; content:"7122631458"; fast_pattern; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-05; sid:2200101; rev:1;)
```

### Suricata: OpenRouter LLM Autopilot Call — DROPPED
<!-- revision: Dropped per critic — fires on ANY OpenRouter API request with no Neural Override-specific content. Not salvageable at specific altitude. -->

### YARA: Neural Override RAT File Detection

Detects Neural Override RAT samples via distinctive function names, Telegram bot identifiers, and AI endpoint strings.
**Status:** compile ✅ compiles · confidence: high · sample: fired ✓
<!-- audit: yarac exit 0. Sample test: fired on constructed positive containing published function names + bot token + AI endpoint; silent on benign Python file. High confidence — the combination of multiple distinctive function names (autopilot_loop, execute_plan, evolve_bot, scada_attack) with the specific bot token or AI endpoint is unique to this malware family. The 250MB filesize cap accommodates the PyInstaller build (214MB). -->
```yara
rule Malware_NeuralOverride_RAT_Strings
{
    meta:
        description = "Detects Neural Override RAT via distinctive function names, Telegram bot token prefix, and autopilot loop strings"
        author = "Actioner"
        date = "2026-12-05"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash1 = "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0"
        hash2 = "e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9"
        hash3 = "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d"
        severity = "critical"

    strings:
        $fn1 = "autopilot_loop" ascii wide
        $fn2 = "execute_plan" ascii wide
        $fn3 = "evolve_bot" ascii wide
        $fn4 = "scada_attack" ascii wide
        $fn5 = "start_ransomware" ascii wide
        $fn6 = "bypass_av" ascii wide
        $fn7 = "get_chrome_passwords" ascii wide
        $fn8 = "polymorph_virus" ascii wide
        $fn9 = "scada_commander.py" ascii wide
        $fn10 = "neural_override" ascii wide

        $bot1 = "7122631458:" ascii wide
        $bot2 = "Skibidi_16_bot" ascii wide
        $bot3 = "5841362765" ascii wide

        $ai1 = "openrouter.ai/api/v1/chat/completions" ascii wide
        $ai2 = "DialoGPT-medium" ascii wide
        $ai3 = "openrouter/free" ascii wide

        $pers1 = "SystemHelper" ascii wide fullword
        $pers2 = "SystemHelperPeriodic" ascii wide

    condition:
        filesize < 250MB and
        (
            (3 of ($fn*) and 1 of ($bot*)) or
            (2 of ($fn*) and 1 of ($ai*)) or
            (1 of ($bot*) and 1 of ($ai*) and 1 of ($fn*)) or
            ($fn10 and 2 of ($fn*) and 1 of ($pers*))
        )
}
```

## Lessons Learned

1. **LLM-integrated malware is here.** Neural Override demonstrates a working model for autonomous attack planning via LLM. While the current implementation uses a free-tier API with no credential rotation, the architecture pattern -- collect telemetry, query LLM, execute plan -- is adaptable and will likely appear in more sophisticated tools.

2. **AI-assisted development accelerates malware evolution.** The 19-to-61 function jump in under 24 hours suggests the developer used AI code generation. Defenders should expect faster iteration cycles from even low-skill actors.

3. **Telegram and messaging platform C2 continues to grow.** The low barrier to entry (no infrastructure to stand up, encrypted by default, bot API is well-documented) makes Telegram an attractive C2 channel. Organizations should monitor for unexpected messaging API traffic from non-approved applications.

4. **SCADA/ICS risk is emergent, not confirmed.** The SCADA attack stub and `scada_commander.py` reference show intent, but the protocol module was not recovered and no ICS victims are identified. CISA advisory AA26-231A covers related AI-generated S7comm tooling. OT network operators should treat this as an early warning.

5. **Stable indicators from poor OPSEC.** The shared bot token, chat ID, and OpenRouter API key across all builds are gifts for detection. Even hobbyist malware with working capabilities demands detection coverage.

## Sources

- [Unit 42 - Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) — primary technical analysis with full IOCs, build timeline, and capability assessment
- [Cloud Security Alliance - Neural Override and CyberAv3ngers: AI Planning and Control-System Impact Are Converging](https://labs.cloudsecurityalliance.org/research/csa-research-note-neural-override-ai-rat-ics-targeting-20261/) — contextualizes Neural Override against CISA advisories AA26-097A, AA26-231A, and emerging ICS threats
- [Brandefense - Neural Override RAT: Working Capabilities](https://brandefense.io/security-news/neural-override-rat-capabilities-scada-limits/) — secondary analysis confirming working capabilities and noting SCADA limitations
- [SecurityOnline - Neural Override RAT Uses AI Autopilot and Telegram Control](https://securityonline.info/neural-override-rat-ai-telegram/) — additional coverage (503 at time of fetch)
- [i10x.ai - Neural Override RAT lets an LLM pick its next attack](https://i10x.ai/news/neural-override-rat-llm-picks-attacks-openrouter-unit-42) — secondary coverage

---
*Report generated by Actioner*
