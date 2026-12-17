# Technical Analysis Report: Neural Override — AI-Powered Python RAT with Telegram C2 and SCADA Targeting (2026-12-15)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-15
Version: 1.0
<!-- revision: critic NEEDS-REVISION applied — defanged IOCs in Remediation; reframed USB autorun caveat; annotated CISA link as generic; added TLS-inspection prerequisite for all Snort/Suricata rules; downgraded Defender-evasion Sigma to medium (behavioral supplement), fixed its description; downgraded both OpenRouter network rules to low/hunting-tier; added TLS-inspection caveats on Telegram network rules. -->

## Executive Summary

Neural Override is a Python-based Windows Remote Access Trojan (RAT) that uses Telegram for command and control (C2) and leverages a commercial LLM API (OpenRouter) for autonomous attack planning. First observed on 2026-07-08 and analyzed across six distinct builds by Palo Alto Unit 42, the RAT features ransomware, credential theft, DDoS, cryptomining, Windows Defender evasion, and a SCADA attack module (not fully recovered). The malware's "autopilot" mode collects system context and sends it to the LLM every 300 seconds to receive a JSON action plan, which it then executes autonomously. Despite ambitious scope (61 functions in later builds), approximately two-thirds of capabilities are stubs or LLM-delegation wrappers. The functional capabilities — including AES-256/RSA-2048 ransomware, Chrome credential exfiltration, multi-vector persistence, and Defender evasion — are assessed as operational. Attribution points to a single operator using the Telegram handle @Xakmee with Ukrainian-language user-facing strings.

## Background: AI-Augmented RAT Development

Neural Override represents an emerging trend of threat actors using large language models (LLMs) to accelerate malware development. The RAT uses a dual AI architecture: a local DialoGPT-medium model for offline operation and OpenRouter's free-tier API (providing access to 417 models) for more sophisticated planning. The LLM integration enables an "autopilot" mode where the RAT autonomously profiles compromised systems, generates attack plans, and executes them without operator input. The inclusion of a SCADA attack module (scada_commander.py), while not fully recovered, signals intent to target industrial control systems. CISA advisory AA26-231A has separately highlighted the emerging risk of AI-generated exploitation scripts targeting PLCs.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-07-08 | Build 1: Minimal Telegram bot with 8 commands, no AI capabilities (.pyc, 59 KB) |
| 2026-08-03 | Build 2: OpenRouter AI integration added, autopilot mode, 19 capabilities (neural_override_v3.py) |
| 2026-08-04 | Build 3: Python source recovered (v9.2/v9.3), 61 functions, SCADA module referenced |
| 2026-08-04 | Build 4: Compiled v9 (.pyc, 127 KB), largest compiled build with 61 capabilities |
| 2026-08-04 | Build 5: PyInstaller PE binary (NeuralOverride.exe, 214 MB), 92 command tokens, HuggingFace inference stack |
| 2026-08-08 | Build 6: Rollback to v3 codebase with 19 functions, suggesting instability in v9 builds |
| 2026-09-15 | Unit 42 publishes IOC file on GitHub |
| 2026-12-02 | Unit 42 publishes full technical analysis |

## Root Cause: Telegram Bot C2 with LLM-Augmented Automation

Initial access vector is not described in the Unit 42 analysis. The RAT is controlled via a Telegram bot (@Skibidi_16_bot, Bot ID 7122631458) operated by user @Xakmee (Chat ID 5841362765). The bot receives commands from the operator or generates them autonomously via the LLM autopilot. A secondary webhook through manybot[.]io is also configured. Once deployed, the RAT establishes persistence through multiple mechanisms and begins autonomous system profiling and attack planning.

## Technical Analysis of the Malicious Payload

### 1. Core Architecture and AI Integration

The RAT is built in Python (3.13 for most builds, 3.14 for the PyInstaller PE) and operates as a Telegram bot polling loop. The core execution flow:

1. **Command reception**: `handle_command()` dispatches operator commands received via Telegram polling
2. **Autopilot loop**: `autopilot_loop()` runs every 300 seconds, collecting hostname, OS, IP, running processes, and disk usage
3. **LLM planning**: `ask_ai()` sends system context to the LLM with a Ukrainian-language prompt requesting an "optimal action plan for maximum damage/control"
4. **Plan execution**: `execute_plan()` iterates the JSON action plan, dispatching each step through `handle_command()`
5. **Model fallback**: Tries local DialoGPT-medium via `init_local_ai()` first, falls back to OpenRouter API
6. **Response caching**: LLM responses cached by MD5 hash to avoid duplicate API calls

The `evolve_bot()` function implements self-modification: it reads its own source (first 8,000 characters), sends it to the LLM with an "improve this code" prompt, and overwrites itself with the output.

### 2. Functional Capabilities (Assessed as Operational)

**Ransomware** (`start_ransomware()`): Generates an RSA-2048 key pair and random 256-bit AES key. Encrypts files in the user's home directory matching extensions: .db, .docx, .jpg, .pdf, .png, .pptx, .py, .txt, .xlsx, .zip. Wraps AES key with RSA-OAEP into `key.enc`. Files are renamed with `.encrypted` suffix.

**Credential Theft** (`get_chrome_passwords()`): Queries Chrome's `Login Data` SQLite database for `origin_url`, `username_value`, `password_value` and exfiltrates via Telegram. Note: does not decrypt DPAPI blobs, so passwords remain encrypted.

**Defender Evasion** (`bypass_av()`): Executes nine `Set-MpPreference` PowerShell commands to disable real-time monitoring, behavior monitoring, script scanning, and IOAV protection. Adds registry entries to suppress Defender notifications.

**Persistence** (`install_persistence()`): Implements six persistence mechanisms (detailed below in Behavioral IOCs).

**DDoS** (`start_ddos()`): Floods a target with requests.

**Cryptomining** (`start_miner()`): Runs XMRig for Monero mining (wallet address truncated/non-functional in recovered samples).

**Lateral Movement** (`spread()`): Scans for SMB hosts via nmap.

### 3. C2 Infrastructure

**Primary C2**: Telegram Bot API (`api[.]telegram[.]org`)
- Bot: @Skibidi_16_bot (ID: 7122631458, display name: "Pomoshnik")
- Bot token: `7122631458:AAG9EWA4[REDACTED]`
- Operator Chat ID: 5841362765
- Operator handle: @Xakmee (display name: "XD")
- Operator channel: @Vsom_Cheat_Crark_Meln

**Secondary webhook**: manybot[.]io/webhook/7122631458/...

**LLM endpoint**: `openrouter[.]ai/api/v1/chat/completions`
- API key: `sk-or-v1-d72076961[REDACTED]`
- Account ID: `user_3CD8sdjJ7nNeLOGEDUrLU8B52WF`
- Model: `openrouter/free` (free tier)

**Hunting signal**: A Python process making outbound HTTPS connections to both `api[.]telegram[.]org` and `openrouter[.]ai` from the same host is a strong behavioral indicator.

### 4. SCADA / ICS Targeting

The RAT references a SCADA attack module (`scada_commander.py`) invoked as `python scada_commander.py --command shutdown`. Functions `scada_attack()` and `grid_attack()` are present, and the LLM autopilot can select them. However, the protocol-level ICS code was not recovered. Only Modbus is mentioned, as a port-scan target on 192[.]168[.]1[.]0/24 (a generic placeholder range) on port 502. No OPC servers, Modbus function codes, or specific ICS protocol details were found in the analyzed builds.

### 5. Anti-Forensics / Evasion Techniques

- Disables Windows Defender real-time, behavior, script, and IOAV protections via PowerShell
- Suppresses Defender notification UI via registry modification
- Build 5 includes unspecified "anti-analysis gating"
- Self-modification via LLM-generated code (`evolve_bot()`)
- Polymorphic virus generation capability (`polymorph_virus()`) — implemented as LLM delegation stub
- PyInstaller onefile packaging (Build 5, 214 MB) bundles all dependencies

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1[.]2[.]3[.]4`)
> - Email addresses: `[at]` replacing @

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| neural_override_v3.py | v3 (Builds 2, 6) | Python RAT source, 19 capabilities with OpenRouter AI |
| neural_override_v9.2.py / v9.3.py | v9.2/v9.3 (Build 3) | Full Python source, 61 functions, SCADA module ref |
| NeuralOverride.exe | v9.2 (Build 5) | PyInstaller PE binary, 92 command tokens, 214 MB |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Windows | (uploaded) | 7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e | Build 1: .pyc, 59,843 bytes, minimal bot |
| Windows | neural_override_v3.py | e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9 | Build 2: .pyc, 57,727 bytes, v3 with AI |
| Windows | neural_override_v9.2.py | cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0 | Build 3: .py source, 79,887 bytes |
| Windows | neural_override_v9.py | fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1 | Build 4: .pyc, 127,373 bytes |
| Windows | NeuralOverride.exe | bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d | Build 5: PE32+ x86-64, 214,234,082 bytes |
| Windows | neural_override_v3.py | 5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657 | Build 6: .pyc, 55,729 bytes, v3 rollback |
| Windows | C:\Windows\System32\SystemHelper.exe | — | Persistence copy |
| Windows | %SystemRoot%\System32\drivers\SystemHelper.exe | — | Persistence copy |
| Windows | %SystemRoot%\Temp\SystemHelper.exe | — | Persistence copy |
| Windows | %TEMP%\SystemHelper_backup.py | — | Self-restore backup |
| Windows | shell:startup\SystemHelper.py | — | Startup folder persistence |
| Windows | (user home)\*.encrypted | — | Ransomware-encrypted files |
| Windows | (user home)\key.enc | — | RSA-wrapped AES key from ransomware |
| Removable | autorun.inf | — | USB spreading via autorun |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | api[.]telegram[.]org | Primary C2 (Telegram Bot API) |
| Domain | openrouter[.]ai | LLM API for autonomous attack planning |
| URL | hxxps://openrouter[.]ai/api/v1/chat/completions | LLM chat completion endpoint |
| Domain | manybot[.]io | Secondary webhook (consumer bot platform) |
| Telegram Bot | @Skibidi_16_bot (ID: 7122631458) | C2 bot |
| Telegram User | @Xakmee (Chat ID: 5841362765) | Operator account |
| Telegram Channel | @Vsom_Cheat_Crark_Meln | Operator channel |
| IP Range | 192[.]168[.]1[.]0/24 | Modbus/nmap scan target (placeholder) |
| Port | 502 | Modbus scan target |
| Port | 20000 | Infrastructure scan target |

### Behavioral

**Persistence mechanisms** (all using the "SystemHelper" name):
1. Registry Run key: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper`
2. Scheduled task: `SystemHelper` (logon trigger)
3. Scheduled task: `SystemHelperPeriodic` (30-minute interval)
4. Windows service: `SystemHelper` (automatic start)
5. Startup folder: `SystemHelper.py` in `shell:startup`
6. System32 copy: `SystemHelper.exe` in `C:\Windows\System32\`

**Defender evasion**: Nine `Set-MpPreference` calls via PowerShell spawned from Python to disable `-DisableRealtimeMonitoring`, `-DisableBehaviorMonitoring`, `-DisableScriptScanning`, `-DisableIOAVProtection`, plus registry entries to suppress notifications.

**Process behavior**: Python process making concurrent outbound HTTPS to both `api[.]telegram[.]org` and `openrouter[.]ai`.

**SCADA invocation**: `python scada_commander.py --command shutdown`

**USB propagation**: `autorun.inf` pointing to `SystemHelper.py` on removable media.

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1059.006 | Python | RAT core is Python; all builds execute Python code |
| T1102 | Web Service | Telegram Bot API and OpenRouter API used for C2 and planning |
| T1071.001 | Web Protocols | HTTPS to Telegram API and OpenRouter for C2 traffic |
| T1547.001 | Registry Run Keys / Startup Folder | SystemHelper added to HKCU Run key and Startup folder |
| T1053.005 | Scheduled Task | SystemHelper and SystemHelperPeriodic scheduled tasks |
| T1543.003 | Windows Service | SystemHelper registered as automatic-start service |
| T1091 | Replication Through Removable Media | autorun.inf on USB with SystemHelper.py |
| T1562.001 | Disable or Modify Tools | Defender disabled via Set-MpPreference PowerShell commands |
| T1112 | Modify Registry | Registry entries to suppress Defender notifications |
| T1555.003 | Credentials from Web Browsers | Chrome Login Data SQLite database queried |
| T1486 | Data Encrypted for Impact | AES-256/RSA-2048 ransomware encrypting user files |
| T1496 | Resource Hijacking | XMRig cryptominer deployment |
| T1498 | Network Denial of Service | DDoS flood capability |
| T1046 | Network Service Discovery | nmap SMB scanning and Modbus port scanning |
| T1105 | Ingress Tool Transfer | v9 builds download additional tools from hard-coded URLs |

## Impact Assessment

The RAT's impact is moderated by its development maturity: approximately two-thirds of the 61 functions in the v9 builds are stubs or LLM-delegation wrappers. However, the remaining third includes functional ransomware, credential theft, Defender evasion, and multi-vector persistence. The LLM autopilot creates a novel risk: even without active operator involvement, a compromised host can autonomously profile its environment and execute attack plans every 300 seconds. The SCADA targeting intent, while lacking recovered protocol-level code, is concerning for OT environments. The PyInstaller build (Build 5) demonstrates packaging for broader distribution. All builds share a single Telegram bot token and OpenRouter API key, suggesting a sole operator in an early development phase.

## Detection & Remediation

### Immediate Detection

```powershell
# Check for SystemHelper persistence
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "SystemHelper" -ErrorAction SilentlyContinue
Get-ScheduledTask | Where-Object {$_.TaskName -match "SystemHelper"}
Get-Service -Name "SystemHelper" -ErrorAction SilentlyContinue
Get-ChildItem -Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -Filter "SystemHelper*"
Get-ChildItem -Path "C:\Windows\System32" -Filter "SystemHelper*"
```

```powershell
# Check for Defender tampering
Get-MpPreference | Select-Object DisableRealtimeMonitoring, DisableBehaviorMonitoring, DisableScriptScanning, DisableIOAVProtection
```

```powershell
# Hunt for known hashes
$hashes = @(
    "7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e",
    "e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9",
    "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0",
    "fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1",
    "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d",
    "5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657"
)
```

### Remediation

1. **Containment**: Isolate affected hosts; block outbound traffic to `api[.]telegram[.]org` and `openrouter[.]ai` at the firewall (assess impact to legitimate Telegram and OpenRouter usage first)
2. **Eradication**: Remove all SystemHelper persistence artifacts (registry key, scheduled tasks, service, startup folder, System32 copies, backup file), remove autorun.inf from removable media
3. **Recovery**: Re-enable Windows Defender protections; restore ransomware-encrypted files from backup (key.enc contains the RSA-wrapped AES key but requires the private key)
4. **Credential rotation**: Rotate all Chrome-stored credentials on affected systems; note that DPAPI-encrypted passwords may not have been successfully exfiltrated but treat as compromised

### Long-Term Hardening

- Monitor for Python processes making outbound connections to both Telegram API and LLM API endpoints
- Implement application whitelisting to prevent unauthorized Python execution
- Enforce Tamper Protection on Windows Defender to prevent programmatic disabling
- Restrict schtasks.exe and service creation from non-administrative Python processes
- Verify USB AutoRun remains disabled via Group Policy (disabled by default on modern Windows; confirm it has not been re-enabled)
- Monitor for SCADA/Modbus port scanning (port 502) from non-OT network segments

## Detection Rules

These detections target Neural Override RAT artifacts at PoC/advisory-specific altitude. Sigma rules convert cleanly to Splunk and CrowdStrike (LogScale); Snort rules validated against Snort 2.9.20; Suricata validated on 7.0.3. Compiles do not equal fires -- verify in your pipeline. **Prerequisite for all Snort/Suricata rules:** both Telegram Bot API and OpenRouter API communicate over HTTPS (TLS); the network rules below require TLS-terminating inspection (SSL/TLS proxy or decryption) to see plaintext HTTP content. Without TLS inspection, only the Suricata `tls.sni` variant (not provided here) would fire on the unencrypted SNI field.

### Sigma: Neural Override SystemHelper Registry Persistence
Detects the RAT installing persistence via its distinctive `SystemHelper` registry Run key pointing to SystemHelper.py or SystemHelper.exe.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert --without-pipeline splunk 0, log_scale 0; splunk_windows pipeline 0. Keys on the unique persistence name+binary combination from install_persistence(). FP risk: legitimate software named "SystemHelper" using a Run key — unlikely but possible in enterprise environments with custom tooling. -->
```yaml
title: Neural Override RAT SystemHelper Registry Persistence
id: b3a7e1f4-9c2d-4e8b-a615-7d0f3c8e2b9a
status: experimental
description: >
    Detects the Neural Override RAT installing persistence via a registry Run key
    for its SystemHelper component, consistent with observed builds v3 through v9.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
    - https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel
author: Actioner
date: 2026/12/15
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|endswith: '\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SystemHelper'
        Details|endswith:
            - 'SystemHelper.py'
            - 'SystemHelper.exe'
    condition: selection
falsepositives:
    - Legitimate software named SystemHelper using a registry Run key
level: high
```

### Sigma: Python-Spawned PowerShell Disabling Defender Real-Time Monitoring (Behavioral Supplement)
Detects Python spawning PowerShell to disable Windows Defender real-time monitoring via Set-MpPreference -DisableRealtimeMonitoring. Behavioral supplement -- not artifact-specific to Neural Override; fires on any Python-to-PowerShell Defender-disable chain.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma convert --without-pipeline splunk 0, log_scale 0; splunk_windows pipeline 0. Keys on the parent-child chain (python → powershell + Set-MpPreference + DisableRealtimeMonitoring). Downgraded from high to medium per critic: behavioral/TTP-layer rule, not artifact-specific. Only matches DisableRealtimeMonitoring, not all nine flags from bypass_av(). FP: admin Python automation scripts disabling Defender, uncommon but possible. -->
```yaml
title: Python-Spawned PowerShell Disabling Defender Real-Time Monitoring
id: c4d8f2a5-0b3e-4f9c-b726-8e1a4d9f3c0b
status: experimental
description: >
    Detects Python spawning PowerShell to disable Windows Defender real-time monitoring
    via Set-MpPreference -DisableRealtimeMonitoring $true. This behavioral pattern is
    consistent with the Neural Override RAT bypass_av() function but is not artifact-specific;
    it matches any Python process chain that disables Defender real-time monitoring only.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/15
tags:
    - attack.t1562.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\python.exe'
            - '\pythonw.exe'
    selection_cmd:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
        CommandLine|contains|all:
            - 'Set-MpPreference'
            - '-DisableRealtimeMonitoring'
            - '$true'
    condition: selection_parent and selection_cmd
falsepositives:
    - Administrators legitimately disabling Defender via Python automation scripts
level: medium
```

### Sigma: Neural Override SystemHelper Scheduled Task Creation
Detects creation of the RAT's SystemHelper or SystemHelperPeriodic scheduled tasks via schtasks.exe.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert --without-pipeline splunk 0, log_scale 0; splunk_windows pipeline 0. Keys on the distinctive task names from install_persistence(). The /create filter reduces noise from task queries. -->
```yaml
title: Neural Override RAT SystemHelper Scheduled Task Creation
id: d5e9a3b6-1c4f-4a0d-c837-9f2b5e0a4d1c
status: experimental
description: >
    Detects the Neural Override RAT creating scheduled tasks named SystemHelper
    or SystemHelperPeriodic for persistence, matching the install_persistence() function.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/15
tags:
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains:
            - 'SystemHelper'
            - 'SystemHelperPeriodic'
    selection_create:
        CommandLine|contains: '/create'
    condition: selection and selection_create
falsepositives:
    - Legitimate software using SystemHelper as a scheduled task name
level: high
```

### Snort: OpenRouter LLM API Traffic (Hunting-Tier)
Detects outbound HTTP to the OpenRouter chat completions API endpoint. Hunting-tier only -- not artifact-specific to Neural Override; fires on all OpenRouter API traffic. Requires TLS inspection to see plaintext HTTP.
**Status:** compile ✅ compiles · confidence: low
<!-- audit: snort 2.9.20 -T exit 0. Downgraded from medium to low per critic: not artifact-specific, fires on ALL OpenRouter traffic. Requires TLS-terminating inspection (openrouter.ai is HTTPS-only). Scope to non-developer segments; pair with host-based Sigma anchors for Neural Override attribution. -->
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - OpenRouter LLM API Chat Completions (Hunting)"; flow:established,to_server; content:"/api/v1/chat/completions"; http_uri; fast_pattern; content:"openrouter"; http_header; sid:2100010; rev:1; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/;)
```

### Snort: Neural Override Telegram Bot C2 (Bot ID 7122631458)
Detects HTTP requests to the Telegram Bot API using the specific bot ID associated with Neural Override. Requires TLS inspection (Telegram API is HTTPS-only).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort 2.9.20 -T exit 0. Keys on the exact bot ID in the URI path (/bot7122631458:). Colon encoded as |3A| for reliable matching. FP: near-zero — this is a specific Telegram bot token prefix. TLS inspection required: api.telegram.org is HTTPS-only. -->
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - Neural Override RAT Telegram Bot C2 (Bot ID 7122631458)"; flow:established,to_server; content:"/bot7122631458|3A|"; http_uri; fast_pattern; sid:2100011; rev:1; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/;)
```

### Suricata: OpenRouter LLM API Traffic (Hunting-Tier)
Detects outbound HTTP to the OpenRouter chat completions endpoint. Hunting-tier only -- not artifact-specific to Neural Override; fires on all OpenRouter API traffic. Requires TLS inspection to see plaintext HTTP.
**Status:** compile ✅ compiles · confidence: low
<!-- audit: suricata 7.0.3 -T exit 0. Downgraded from medium to low per critic: not artifact-specific, fires on ALL OpenRouter traffic. Requires TLS-terminating inspection (openrouter.ai is HTTPS-only). Uses dot-notation sticky buffers (http.uri, http.host). Scope to non-developer segments; pair with host-based Sigma anchors. -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - OpenRouter LLM API Chat Completions (Hunting)"; flow:established,to_server; http.uri; content:"/api/v1/chat/completions"; fast_pattern; http.host; content:"openrouter.ai"; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-15; sid:2200010; rev:1;)
```

### Suricata: Neural Override Telegram Bot C2 (Bot ID 7122631458)
Detects HTTP to the Telegram Bot API with the specific bot ID and host, providing high-confidence C2 identification. Requires TLS inspection (Telegram API is HTTPS-only).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata 7.0.3 -T exit 0. Keys on exact bot ID in URI + api.telegram.org host. FP: near-zero — specific bot token. TLS inspection required: api.telegram.org is HTTPS-only. -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Telegram Bot C2 (Bot ID 7122631458)"; flow:established,to_server; http.uri; content:"/bot7122631458:"; fast_pattern; http.host; content:"api.telegram.org"; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-15; sid:2200011; rev:1;)
```

### YARA: Neural Override RAT Python Source/Compiled Strings
Detects Neural Override RAT binaries and scripts via distinctive string combinations including title banners, function names, Telegram bot identifiers, and persistence artifacts.
**Status:** compile ✅ compiles · confidence: high · sample: fired ✓
<!-- audit: yarac exit 0. yara pos.txt MATCHED (Malware_NeuralOverride_RAT_Strings), neg.txt QUIET. Positive sample constructed from published source strings (title banner, function names, bot ID, persistence name). Condition requires intersection of title+functions, title+telegram, telegram+functions, or functions+persistence+openrouter to minimize FPs. -->
```yara
rule Malware_NeuralOverride_RAT_Strings
{
    meta:
        description = "Detects Neural Override AI-powered Python RAT by distinctive strings found in source and compiled builds"
        author = "Actioner"
        date = "2026-12-15"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash = "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0"
        severity = "critical"

    strings:
        $title1 = "NEURAL OVERRIDE" ascii wide nocase
        $title2 = "neural_override" ascii wide
        $title3 = "AI COMMANDER PLUS" ascii wide nocase
        $title4 = "AUTO DEPENDENCY MANAGER" ascii wide nocase

        $func1 = "autopilot_loop" ascii
        $func2 = "scada_attack" ascii
        $func3 = "scada_commander" ascii
        $func4 = "grid_attack" ascii
        $func5 = "evolve_bot" ascii
        $func6 = "start_ransomware" ascii
        $func7 = "bypass_av" ascii
        $func8 = "polymorph_virus" ascii

        $persist1 = "SystemHelper" ascii wide
        $persist2 = "SystemHelper_backup" ascii wide

        $tg_bot = "Skibidi_16_bot" ascii wide
        $tg_chat = "5841362765" ascii
        $tg_botid = "7122631458" ascii

        $openrouter = "openrouter" ascii wide nocase

    condition:
        filesize < 250MB and
        (
            (1 of ($title*) and 2 of ($func*)) or
            (1 of ($title*) and 1 of ($tg_*)) or
            ($tg_bot and 2 of ($func*)) or
            (3 of ($func*) and 1 of ($persist*) and $openrouter)
        )
}
```

## Lessons Learned

1. **LLM-augmented malware development is here**: Neural Override demonstrates that threat actors are using LLMs not just to write malware, but to embed LLM planning as a runtime capability. The autopilot loop represents a shift from operator-dependent RATs to semi-autonomous agents.

2. **Quantity over quality, but functional cores exist**: While two-thirds of the codebase is stubs or LLM-delegation, the remaining third includes operational ransomware, credential theft, and persistence. Defenders should not dismiss LLM-generated malware as non-functional.

3. **Free-tier AI services lower the barrier**: The operator used free-tier OpenRouter API and consumer platforms (manybot.io) — requiring no financial investment beyond development time. This lowers the barrier for less-resourced threat actors.

4. **SCADA targeting intent signals escalation risk**: Even without recovered protocol-level code, the SCADA module references and autopilot's ability to invoke `scada_attack()` signal that OT-targeting capabilities are being developed or planned. OT defenders should monitor for Modbus port scanning from IT segments.

5. **Development velocity and rollback patterns**: The rapid progression from 8 to 61 to 92 capabilities in one month, followed by a rollback to v3, suggests LLM-assisted code generation that outpaces the operator's ability to stabilize. This creates a noisy but fast-moving development cycle that defenders should expect to see more of.

## Sources

- [Palo Alto Unit 42 - Neural Override AI-Orchestrated RAT](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) — Primary technical analysis of all six builds, capability assessment, and attribution
- [Unit 42 Timely Threat Intel GitHub (IOC File)](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel) — SHA-256 hashes, Telegram/OpenRouter identifiers, and host indicators for all builds
- [CISA Advisory AA26-231A](https://www.cisa.gov/news-events/cybersecurity-advisories) — Referenced advisory on AI-generated exploitation scripts targeting PLCs (note: link points to CISA advisories index; the specific AA26-231A URL was not publicly catalogued at time of writing)

---
*Report generated by Actioner*
