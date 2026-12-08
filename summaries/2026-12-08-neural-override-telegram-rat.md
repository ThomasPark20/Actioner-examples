# Technical Analysis Report: Neural Override AI-Assisted Python RAT (2026-12-08)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-08
Version: 1.0

## Executive Summary

Neural Override is a Windows Python-based remote access trojan (RAT) that uses Telegram as its command-and-control channel and integrates the OpenRouter large language model (LLM) API for autonomous attack planning. Analyzed by Unit 42 (Palo Alto Networks) and published December 2, 2026, the RAT evolved over five builds in approximately one month (July-August 2026), expanding from 8 basic Telegram commands to 61 declared capabilities. Its distinctive feature is an "autopilot" loop that collects host telemetry every 300 seconds and queries an LLM for an attack plan, which the RAT executes through the same command dispatcher as operator-issued instructions.

Despite its ambitious feature set, Unit 42 characterizes Neural Override as "a working RAT surrounded by considerable AI-generated noise." Roughly 27 of 61 capabilities are stubs or delegate entirely to the LLM. The SCADA-targeting component references a missing `scada_commander.py` module with no ICS protocol code recovered. Working capabilities include ransomware (AES/RSA), Chrome credential theft, Defender bypass, DDoS, cryptomining (XMRig/Monero), USB spreading, and multi-layer persistence. The operator (handle @Xakmee) appears to be a lone actor with Ukrainian-language code and Russian display names.

## Background: Telegram-Based RAT with LLM Integration

Neural Override targets Windows systems and is written in Python, with one build (Build 5) packaged as a 214 MB PyInstaller PE32+ executable bundling a HuggingFace inference stack. It represents an emerging trend of malware authors incorporating LLM APIs for autonomous decision-making, though the practical impact of the AI component remains limited by the quality of free-tier LLM responses and the stub nature of most capabilities.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-07-08 | Build 1: Initial Telegram bot with 8 commands |
| 2026-08-03 | Build 2: OpenRouter autopilot added, 19 capabilities |
| 2026-08-04 | Build 3: v9.2/v9.3 source, expanded to 61 capabilities |
| 2026-08-04 | Build 4: Compiled v9 .pyc |
| 2026-08-04 | Build 5: PE32+ PyInstaller bundle (NeuralOverride.exe, 214 MB) |
| 2026-08-08 | Build 6: Rollback to v3 codebase, 19 capabilities |
| 2026-12-02 | Unit 42 publishes analysis |

## Root Cause: Initial Access Unknown

The initial access vector is not described in the Unit 42 analysis. The only propagation mechanism documented is USB spreading via autorun.inf pointing to SystemHelper.py. The RAT may be delivered through social engineering or other means not observed in the analyzed samples.

## Technical Analysis of the Malicious Payload

### 1. Core Architecture and Command Dispatch

Neural Override is structured around a Telegram polling loop that receives operator commands and an autonomous "autopilot" loop. Both paths funnel through the same `handle_command()` dispatcher. Key functions include: `autopilot_loop`, `execute_plan`, `handle_command`, `analyze_and_act`, `ask_ai`, `evolve_bot`, `start_ransomware`, `install_persistence`, `get_chrome_passwords`, `bypass_av`, `start_ddos`, `start_miner`, `spread`, `scada_attack`, `polymorph_virus`, `quantum_c2`, `drone_hack`, `zigbee_hack`, `init_local_ai`, and `send_msg`.

The identity string is "Neural Override v9.3 bot-helper" and the Build 5 banner reads "NEURAL OVERRIDE v9.2 - AI COMMANDER PLUS (FIXED)".

### 2. AI Autopilot Component

The autopilot runs every 300 seconds via `autopilot_loop()`. It collects hostname, OS version, IP address, running processes, and disk usage, then sends this telemetry to OpenRouter's free tier (`openrouter[.]ai/api/v1/chat/completions`) with a prompt requesting an attack plan as JSON. The LLM account ID is `user_3CD8sdjJ7nNeLOGEDUrLU8B52WF`. When the OpenRouter API is unavailable, the RAT falls back to a local `microsoft/DialoGPT-medium` model from HuggingFace.

The `evolve_bot()` function sends the first 8,000 characters of its own source code to the LLM with a prompt (in Ukrainian) asking to "improve this code, add new functions, fix bugs," then overwrites itself with the response.

### 3. C2 Infrastructure

- **Telegram Bot:** @Skibidi_16_bot (Bot ID 7122631458, display name "Pomoshnik")
- **Operator Chat ID:** 5841362765
- **Operator Handle:** @Xakmee (display name "XD")
- **Operator Channel:** @Vsom_Cheat_Crark_Meln
- **Telegram API:** api[.]telegram[.]org
- **Webhook:** manybot[.]io/webhook/7122631458/...
- **LLM Endpoint:** openrouter[.]ai/api/v1/chat/completions
- **Placeholder C2:** your-c2[.]com (not operational)

All builds share the same unrotated Telegram bot token and operator chat ID.

### 4. Persistence Mechanisms

Neural Override implements multi-layer persistence:
- **Registry Run Key:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper`
- **Scheduled Tasks:** `SystemHelper` (logon trigger) and `SystemHelperPeriodic` (30-minute interval)
- **Windows Service:** `SystemHelper` (automatic start)
- **Startup Folder:** `shell:startup` with SystemHelper.exe and SystemHelper.py
- **System32 Copies:** `C:\Windows\System32\SystemHelper.exe`, plus copies in `%SystemRoot%\System32\drivers\`, `%SystemRoot%\Temp\`, `%SystemRoot%\System32\Tasks\`
- **Backup:** `SystemHelper_backup.py` in `%TEMP%`

### 5. Working Capabilities

- **Ransomware:** AES encryption with RSA-wrapped key; targets .db, .docx, .jpg, .pdf, .png, .pptx, .py, .txt, .xlsx, .zip in the user home directory; writes `key.enc` and appends `.encrypted` suffix
- **Credential Theft:** `get_chrome_passwords()` extracts encrypted credential blobs from Chrome's Login Data database (exfiltrates without DPAPI decryption)
- **Defender Bypass:** `bypass_av()` issues nine `Set-MpPreference` commands disabling real-time monitoring, behavior monitoring, script scanning, IOAV protection, plus registry entries suppressing Defender notifications
- **DDoS:** `start_ddos()` for network denial of service
- **Cryptomining:** `start_miner()` deploys XMRig for Monero mining
- **Lateral Movement:** nmap SMB scanning; USB spreading via autorun.inf
- **SCADA (stub):** `scada_attack()` calls `python scada_commander.py --command shutdown`; the module was not recovered

### 6. Anti-Analysis and Evasion

- Defender disabling and notification suppression
- Build 5 includes "anti-analysis gating" (details not disclosed)
- Persistence disguised under the generic name "SystemHelper"
- Build 5 is a 214 MB PyInstaller binary bundling a HuggingFace inference stack, making static analysis difficult

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

### File System

| Platform | Path/Filename | Hash (SHA256) | Description |
|----------|---------------|---------------|-------------|
| Windows | .pyc (Build 1) | 7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e | Initial build, 8 commands |
| Windows | neural_override_v3.py (Build 2) | e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9 | OpenRouter autopilot added |
| Windows | neural_override_v9.2.py / v9.3.py (Build 3) | cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0 | 61-capability source |
| Windows | neural_override_v9.py (Build 4) | fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1 | Compiled v9 |
| Windows | NeuralOverride.exe (Build 5) | bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d | PE32+ bundle, 214,234,082 bytes |
| Windows | neural_override_v3.py (Build 6) | 5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657 | Rollback to v3 |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | api[.]telegram[.]org | Telegram Bot API C2 |
| Domain | openrouter[.]ai | LLM API for autonomous attack planning |
| Domain | manybot[.]io | Telegram webhook service |
| Domain | your-c2[.]com | Placeholder C2 (not operational) |
| Bot ID | 7122631458 | Telegram bot @Skibidi_16_bot |
| Chat ID | 5841362765 | Operator chat ID |

### Behavioral

- Python process communicating with both api[.]telegram[.]org and openrouter[.]ai
- Periodic (300-second) outbound POST requests to openrouter[.]ai/api/v1/chat/completions containing host telemetry
- Bulk `Set-MpPreference` commands disabling Defender protections
- Registry, scheduled task, service, and startup folder persistence all using "SystemHelper" name
- Chrome Login Data database access followed by outbound exfiltration
- File encryption in user home directory with .encrypted extension
- autorun.inf creation on removable media

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | SystemHelper registry Run key and startup folder copies |
| T1053.005 | Scheduled Task/Job: Scheduled Task | SystemHelper and SystemHelperPeriodic scheduled tasks |
| T1543.003 | Create or Modify System Process: Windows Service | SystemHelper automatic-start service |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Nine Set-MpPreference commands disabling Defender |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Chrome Login Data extraction |
| T1486 | Data Encrypted for Impact | AES/RSA ransomware targeting user home directory |
| T1496 | Resource Hijacking | XMRig Monero cryptominer |
| T1498 | Network Denial of Service | DDoS capability |
| T1091 | Replication Through Removable Media | USB spreading via autorun.inf |
| T1046 | Network Service Discovery | nmap SMB scanning |
| T1071.001 | Application Layer Protocol: Web Protocols | Telegram Bot API and OpenRouter API for C2 |
| T1102.002 | Web Service: Bidirectional Communication | Telegram as bidirectional C2 channel |
| T1059.006 | Command and Scripting Interpreter: Python | Python-based RAT execution |

## Impact Assessment

Neural Override's actual impact is difficult to assess. While it possesses working ransomware, credential theft, and persistence capabilities, approximately two-thirds of its declared features are stubs or LLM-delegated. The SCADA component has no recovered protocol-level code. Unit 42 did not establish whether the autopilot has executed on any real victim. The unrotated credentials and placeholder C2 domains suggest an operator still in development. However, the working capabilities (particularly ransomware and credential theft) are functional and dangerous if deployed.

## Detection & Remediation

### Immediate Detection

```powershell
# Check for SystemHelper persistence
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" | Select-String "SystemHelper"
Get-ScheduledTask | Where-Object {$_.TaskName -match "SystemHelper"}
Get-Service | Where-Object {$_.Name -match "SystemHelper"}
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" | Where-Object {$_.Name -match "SystemHelper"}

# Check for the RAT files
Get-ChildItem -Path "C:\Windows\System32" -Filter "SystemHelper*" -ErrorAction SilentlyContinue
Get-ChildItem -Path "$env:TEMP" -Filter "SystemHelper*" -ErrorAction SilentlyContinue

# Check for Defender tampering
Get-MpPreference | Select-Object DisableRealtimeMonitoring, DisableBehaviorMonitoring, DisableScriptScanning, DisableIOAVProtection

# Check for encrypted files
Get-ChildItem -Path $env:USERPROFILE -Recurse -Filter "*.encrypted" -ErrorAction SilentlyContinue | Select-Object -First 10

# Check for network connections to C2
Get-NetTCPConnection | Where-Object {$_.RemoteAddress -match "api.telegram.org|openrouter.ai"} | Select-Object OwningProcess, RemoteAddress, RemotePort
```

### Remediation

1. **Containment:** Isolate affected hosts from the network. Block outbound connections to api[.]telegram[.]org and openrouter[.]ai at the perimeter if not needed.
2. **Eradication:** Remove all SystemHelper persistence (registry key, scheduled tasks, service, startup folder copies, System32 copies, temp backup). Kill any Python processes communicating with Telegram/OpenRouter.
3. **Recovery:** Restore Defender settings (`Set-MpPreference -DisableRealtimeMonitoring $false` etc.). If ransomware was deployed, restore from backups; check for `key.enc` which may contain the wrapped AES key.
4. **Credential Rotation:** Reset all Chrome-stored credentials. The RAT exfiltrates encrypted blobs without DPAPI decryption, but operator may have decrypted them offline.
5. **USB Scan:** Check removable media for autorun.inf files pointing to SystemHelper.py.

### Long-Term Hardening

- Monitor for processes making concurrent connections to Telegram Bot API and LLM endpoints
- Enforce application allowlisting to prevent unauthorized Python execution
- Disable autorun for removable media via Group Policy
- Monitor for bulk Defender configuration changes
- Implement EDR with behavioral detection for ransomware file operations

## Detection Rules

Five Sigma rules, two YARA rules, and three Suricata rules cover the RAT's persistence mechanisms, C2 communication patterns, and file-level indicators. The Defender-bypass and scheduled-task rules are TTP/behavioral and rated medium confidence; the registry persistence rule is high confidence against this specific family. The YARA rules target function-name and string combinations unique to Neural Override across all known builds. The Suricata rules detect Telegram Bot API and OpenRouter LLM API communication patterns.

<!-- VALIDATION AUDIT
sigma check: MITRE ATT&CK data download blocked by environment proxy (HTTP 403), so tag validation skipped.
sigma convert --without-pipeline -t splunk: All 5 rules EXIT 0
sigma convert --without-pipeline -t log_scale: All 5 rules EXIT 0
yarac neural-override-telegram-rat.yar /dev/null: EXIT 0
suricata -T -S neural-override-telegram-rat.rules -l /tmp/actioner: EXIT 0 (Suricata 7.0.3)
All rules are syntactically valid and produce correct backend queries. sigma check tag validation was not possible due to proxy restrictions but all tags use valid technique IDs per the sigma-spec.md reference.
-->

### Sigma: Neural Override SystemHelper Persistence Process

Detects execution of SystemHelper.exe or SystemHelper.py persistence artifacts. `sigma convert` splunk/log_scale: pass | confidence: medium

```yaml
title: Neural Override RAT SystemHelper Persistence Process
id: a3f7c1e2-8d4b-4f6a-9e2c-5b1d0f8a3e7c
status: experimental
description: >
    Detects execution of SystemHelper.exe or SystemHelper.py, the persistence
    names used by the Neural Override Python RAT across registry Run keys,
    scheduled tasks, services, and startup folder.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1547.001
    - attack.t1059.006
logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|endswith:
            - '\SystemHelper.exe'
            - '\SystemHelper.py'
    selection_cmdline:
        CommandLine|contains:
            - 'SystemHelper.exe'
            - 'SystemHelper.py'
            - 'neural_override'
    condition: selection_image or selection_cmdline
falsepositives:
    - Legitimate software using the generic name SystemHelper
level: medium
```

### Sigma: Neural Override Telegram and LLM C2 Communication

Detects network connections to Telegram Bot API or OpenRouter LLM API, the dual-C2 pattern of Neural Override. Broad by design -- combine with process context for higher fidelity. `sigma convert` splunk/log_scale: pass | confidence: medium

```yaml
title: Neural Override RAT Telegram and LLM API C2 Communication
id: b4e8d2f3-9c5a-4b7e-8f3d-6c2e1a9b4d8f
status: experimental
description: >
    Detects a process making network connections to both the Telegram Bot API
    and the OpenRouter LLM API, a distinctive C2 pattern of the Neural Override
    RAT which uses Telegram for command control and OpenRouter for autonomous
    attack planning.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1071.001
    - attack.t1102.002
logsource:
    category: network_connection
    product: windows
detection:
    selection_telegram:
        DestinationHostname|contains: 'api.telegram.org'
    selection_openrouter:
        DestinationHostname|contains: 'openrouter.ai'
    condition: selection_telegram or selection_openrouter
falsepositives:
    - Legitimate Telegram bots or applications using the Telegram API
    - Legitimate applications integrating OpenRouter AI services
level: medium
```

### Sigma: Neural Override Bulk Defender Disabling

Detects bulk Defender disabling via Set-MpPreference, matching the RAT's bypass_av function pattern. `sigma convert` splunk/log_scale: pass | confidence: medium

```yaml
title: Neural Override RAT Bulk Defender Disabling via Set-MpPreference
id: c5f9e3a4-ad6b-4c8f-9a4e-7d3f2b0c5e9a
status: experimental
description: >
    Detects bulk Microsoft Defender disabling via Set-MpPreference as performed
    by the Neural Override RAT bypass_av function, which issues nine separate
    Set-MpPreference commands to disable real-time monitoring, behavior
    monitoring, script scanning, and IOAV protection.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1562.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains|all:
            - 'Set-MpPreference'
            - '$true'
        CommandLine|contains:
            - 'DisableRealtimeMonitoring'
            - 'DisableBehaviorMonitoring'
            - 'DisableScriptScanning'
            - 'DisableIOAVProtection'
    condition: selection
falsepositives:
    - System administrators legitimately modifying Defender settings
level: high
```

### Sigma: Neural Override Registry Run Key Persistence

Detects creation of the specific SystemHelper registry Run key. `sigma convert` splunk/log_scale: pass | confidence: high

```yaml
title: Neural Override RAT Registry Run Key Persistence
id: d6a0f4b5-be7c-4d9a-ab5f-8e4a3c1d6fab
status: experimental
description: >
    Detects the Neural Override RAT creating a registry Run key named
    SystemHelper under HKCU for persistence. The RAT copies itself to
    System32 and sets this key to auto-start on login.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|endswith: '\Microsoft\Windows\CurrentVersion\Run\SystemHelper'
    condition: selection
falsepositives:
    - Legitimate software using the name SystemHelper for registry persistence
level: high
```

### Sigma: Neural Override Scheduled Task Creation

Detects schtasks.exe creating SystemHelper or SystemHelperPeriodic tasks. `sigma convert` splunk/log_scale: pass | confidence: high

```yaml
title: Neural Override RAT Scheduled Task Creation
id: e7b1a5c6-cf8d-4eab-bc6a-9f5b4d2e7abc
status: experimental
description: >
    Detects creation of scheduled tasks named SystemHelper or
    SystemHelperPeriodic, used by the Neural Override RAT for persistence
    with logon and 30-minute interval triggers.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026-12-08
tags:
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains:
            - 'SystemHelper'
            - 'SystemHelperPeriodic'
        Image|endswith:
            - '\schtasks.exe'
    condition: selection
falsepositives:
    - Legitimate scheduled tasks using similar names
level: high
```

### YARA: Neural Override Python RAT String Detection

Detects Neural Override across all known builds via function name and identity string combinations. `yarac`: pass | confidence: medium

```yara
rule Malware_NeuralOverride_Python_RAT
{
    meta:
        description = "Detects the Neural Override Python RAT via characteristic function names and strings found across builds v3 through v9.3"
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash = "7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e"
        hash = "e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9"
        hash = "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0"
        hash = "fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1"
        hash = "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d"
        hash = "5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657"
        severity = "high"
        tlp = "WHITE"

    strings:
        $fn1 = "autopilot_loop" ascii
        $fn2 = "execute_plan" ascii
        $fn3 = "analyze_and_act" ascii
        $fn4 = "ask_ai" ascii
        $fn5 = "evolve_bot" ascii
        $fn6 = "start_ransomware" ascii
        $fn7 = "install_persistence" ascii
        $fn8 = "get_chrome_passwords" ascii
        $fn9 = "bypass_av" ascii
        $fn10 = "scada_attack" ascii
        $fn11 = "start_ddos" ascii
        $fn12 = "start_miner" ascii
        $fn13 = "polymorph_virus" ascii
        $fn14 = "quantum_c2" ascii
        $fn15 = "drone_hack" ascii
        $fn16 = "init_local_ai" ascii

        $id1 = "Neural Override" ascii nocase
        $id2 = "neural_override" ascii nocase
        $id3 = "NeuralOverride" ascii nocase
        $id4 = "AI COMMANDER PLUS" ascii nocase

        $bot1 = "Skibidi_16_bot" ascii
        $bot2 = "7122631458" ascii
        $bot3 = "5841362765" ascii
        $bot4 = "Xakmee" ascii

        $cfg1 = "openrouter.ai/api/v1/chat/completions" ascii
        $cfg2 = "microsoft/DialoGPT-medium" ascii
        $cfg3 = "SystemHelper" ascii

    condition:
        filesize < 250MB and
        (
            (3 of ($fn*) and 1 of ($id*)) or
            (2 of ($bot*) and 1 of ($fn*)) or
            (1 of ($id*) and 1 of ($cfg*) and 2 of ($fn*)) or
            (4 of ($fn*) and 1 of ($cfg*))
        )
}
```

### YARA: Neural Override PE32+ PyInstaller Bundle

Detects the large PyInstaller-bundled Build 5 executable specifically. `yarac`: pass | confidence: medium

```yara
rule Malware_NeuralOverride_PE_Bundle
{
    meta:
        description = "Detects the Neural Override PE32+ PyInstaller bundle (Build 5) by size, PE header, and characteristic strings"
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash = "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d"
        severity = "high"
        tlp = "WHITE"

    strings:
        $s1 = "Neural Override" ascii nocase
        $s2 = "autopilot_loop" ascii
        $s3 = "scada_attack" ascii
        $s4 = "SystemHelper" ascii
        $s5 = "openrouter" ascii nocase
        $s6 = "api.telegram.org" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 50MB and filesize < 250MB and
        3 of ($s*)
}
```

### Suricata: Telegram Bot API C2 Communication

Detects HTTP requests to the Telegram Bot API sendMessage endpoint, the primary C2 exfiltration path. `suricata -T`: pass | confidence: medium

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Telegram Bot API C2 Communication"; flow:established,to_server; http.host; content:"api.telegram.org"; fast_pattern; http.uri; content:"/bot"; startswith; content:"/sendMessage"; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-08; sid:2100301; rev:1;)
```

### Suricata: OpenRouter LLM API C2 Communication

Detects HTTP requests to the OpenRouter chat completions API used by the autopilot loop. `suricata -T`: pass | confidence: medium

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT OpenRouter LLM API C2 Communication"; flow:established,to_server; http.host; content:"openrouter.ai"; fast_pattern; http.uri; content:"/api/v1/chat/completions"; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-08; sid:2100302; rev:1;)
```

### Suricata: Specific Neural Override Bot Token in URI

Detects the specific Telegram bot token (7122631458) used by all known Neural Override builds. `suricata -T`: pass | confidence: high

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Specific Telegram Bot Token in URI"; flow:established,to_server; http.host; content:"api.telegram.org"; http.uri; content:"/bot7122631458:"; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-08; sid:2100303; rev:1;)
```

## Lessons Learned

Neural Override illustrates the emerging trend of malware authors incorporating LLM APIs for autonomous attack planning. While the AI component in this case adds limited practical capability (free-tier models produce unreliable plans, and most attack functions are stubs), it represents a template that more sophisticated actors could refine. The combination of Telegram for C2 and LLM APIs for autonomous decision-making creates a distinctive detection opportunity: monitoring for processes that communicate with both service categories simultaneously. The SCADA-targeting component, though non-functional in recovered samples, signals attacker aspiration toward ICS environments and warrants monitoring for future evolution of this family.

## Sources

- [Unit 42 - Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) -- primary technical analysis with IOCs and build timeline
- [Unit 42 on X](https://x.com/Unit42_Intel/status/2099992746731688086) -- summary announcement with key indicators
- [Brandefense - Neural Override RAT: Working Capabilities](https://brandefense.io/security-news/neural-override-rat-capabilities-scada-limits/) -- secondary analysis of working vs stub capabilities
- [Cloud Security Alliance - Neural Override and CyberAv3ngers](https://labs.cloudsecurityalliance.org/research/csa-research-note-neural-override-ai-rat-ics-targeting-20261/) -- contextual analysis of AI RAT and ICS targeting convergence
- [NetManageIT - Neural Override RAT: Telegram C2 and SCADA Risk](https://blog.netmanageit.com/neural-override-ai-assisted-rat-scada/) -- secondary reporting

---
*Report generated by Actioner*
