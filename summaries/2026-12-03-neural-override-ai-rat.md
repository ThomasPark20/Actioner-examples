# Technical Analysis Report: Neural Override AI-Powered Python RAT (2026-12-03)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-03
Version: FINAL
<!-- revision: 2026-12-03 — (1) SystemHelper Sigma confidence downgraded high→medium (plausible legitimate name); (2) YARA "sample: fired" removed (test used fabricated file, not real sample); (3) Snort audit comment clarified re Snort 2/3 comma vs sticky-buffer syntax mix; (4) Detection & Remediation section: added note that domain values are non-defanged for firewall copy-paste; (5) CISA source demoted from standalone link to inline note (generic index URL, not direct advisory). -->

## Executive Summary

Neural Override is an AI-assisted Windows remote access trojan (RAT) written in Python that uses Telegram for command and control and OpenRouter (LLM API) for autonomous attack planning. Documented by Unit 42 in September 2026, the RAT evolved through at least six builds — from a basic 8-function .pyc to a 214 MB PyInstaller executable bundling 92 command tokens and a local HuggingFace inference stack. Its capabilities include ransomware (RSA-2048/AES-256), credential theft (Chrome Login Data), DDoS, cryptomining (XMRig), lateral movement via SMB, USB spreading, Defender evasion, and a SCADA attack module that invokes an external `scada_commander.py` script. The malware's distinguishing feature is an "autopilot" loop that sends system reconnaissance to a large language model every 300 seconds and executes the returned JSON attack plan — the first documented case of a RAT delegating tactical decisions to an LLM at runtime. The operator appears to be a single Ukrainian-speaking individual (@Xakmee) using free-tier infrastructure.

## Background: AI-Augmented Commodity RAT with ICS Ambitions

Neural Override represents a novel but low-sophistication threat: a solo developer using AI assistance to rapidly iterate a multi-capability RAT. The malware targets Windows systems and uses entirely legitimate services (Telegram Bot API, OpenRouter free tier) as C2 and decision-making infrastructure, making network-level detection reliant on recognizing the specific bot token and API endpoints rather than custom protocol signatures. The SCADA targeting component — an external `scada_commander.py` module invoking Modbus commands — was not recovered, leaving the actual ICS threat partially unevaluated. CISA advisory AA26-231A is cited in the analysis as context for AI-generated PLC exploitation scripts.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-07-08 | Build 1: Initial .pyc (59,843 bytes), 8 capabilities, no AI integration |
| 2026-08-03 | Build 2: .pyc adds OpenRouter AI (19 capabilities), `neural_override_v3.py` |
| 2026-08-04 | Build 3: Full .py source (79,887 bytes, 61 functions), v9.2/v9.3 |
| 2026-08-04 | Build 4: Compiled .pyc of v9 (127,373 bytes) |
| 2026-08-04 (est.) | Build 5: PyInstaller PE32+ GUI executable (214 MB), 92 command tokens |
| 2026-08-08 | Build 6: .pyc rollback to v3 (19 functions), regression to Build 2 scope |

## Root Cause: Telegram-Delivered RAT

The initial access vector is not documented in the Unit 42 analysis. The RAT is delivered as either a Python .pyc bytecode file, a .py source script, or a PyInstaller-packaged Windows executable (NeuralOverride.exe). Lateral movement uses SMB scanning (nmap against local subnets) and USB spreading via autorun.inf pointing to SystemHelper.py.

## Technical Analysis of the Malicious Payload

### 1. Core Architecture and AI Integration

The RAT's central innovation is the `autopilot_loop()` function, which runs as a background thread every 300 seconds. It collects system reconnaissance (hostname, OS version, IP, running processes, disk usage), sends this context to the OpenRouter LLM API (`openrouter[.]ai/api/v1/chat/completions`) with a Ukrainian-language system prompt identifying the bot as "Neural Override v9.3 bot-helper" and asking for "an optimal action plan for maximum damage/control." The LLM returns a JSON plan which `execute_plan()` parses and feeds to `handle_command()`.

The AI backend uses the free tier of OpenRouter (model `openrouter/free`), with the API key `sk-or-v1-d72076961[REDACTED]` tied to account `user_3CD8sdjJ7nNeLOGEDUrLU8B52WF`. A local fallback uses `microsoft/DialoGPT-medium` via HuggingFace, with responses cached by MD5 hash. Build 5 bundles the full HuggingFace inference stack in its PyInstaller package.

The `evolve_bot()` function sends the first 8,000 characters of its own source code to the LLM and overwrites itself with the returned output — a rudimentary self-modification mechanism. Approximately 13 functions delegate decisions to the LLM, including `polymorph_virus()`.

### 2. Persistence Mechanisms

`install_persistence()` deploys five redundant persistence methods:
- **Registry Run key:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper`
- **Scheduled tasks:** `SystemHelper` (logon trigger), `SystemHelperPeriodic` (30-minute interval)
- **Windows service:** `SystemHelper` (auto-start)
- **Startup folder:** Copy to `shell:startup`
- **File copies:** `C:\Windows\System32\SystemHelper.exe`, `%SystemRoot%\System32\drivers\`, `%SystemRoot%\Temp\`, `%SystemRoot%\System32\Tasks\`
- **Self-restoration:** `SystemHelper_backup.py` in `%TEMP%`

### 3. C2 Infrastructure

**Primary C2 — Telegram Bot API:**
- Bot: @Skibidi_16_bot (ID 7122631458, display name "Pomoshnik")
- Bot token: `7122631458:AAG9EWA4[REDACTED]`
- Operator CHAT_ID: `5841362765`
- Operator handle: @Xakmee (display name "XD")
- Channel: @Vsom_Cheat_Crark_Meln
- Webhook: `manybot[.]io/webhook/7122631458/...`
- Communication: HTTPS polling to `api[.]telegram[.]org`

**Secondary — LLM API:**
- Endpoint: `hxxps://openrouter[.]ai/api/v1/chat/completions`
- Polling interval: 300 seconds (autopilot loop)

### 4. Capability Breakdown

**Ransomware** (`start_ransomware`): Generates RSA-2048 keypair, 256-bit AES key with OAEP wrapping and PKCS7 padding. Targets extensions: .db, .docx, .jpg, .pdf, .png, .pptx, .py, .txt, .xlsx, .zip under the user's home directory. Files renamed with `.encrypted` suffix. Wrapped key written to `key.enc`. Assessed as functional by Unit 42.

**Credential theft** (`get_chrome_passwords`): Reads Chrome Login Data SQLite database (origin_url, username_value, password_value). No DPAPI decryption — values exfiltrated encrypted. Results sent via Telegram.

**Defender evasion** (`bypass_av`): Nine `Set-MpPreference` commands disabling real-time monitoring, behavior monitoring, script scanning, and IOAV protection, plus registry entries suppressing notifications.

**DDoS** (`start_ddos`): Floods targets from the infected host.

**Cryptomining** (`start_miner`): Runs XMRig with a truncated/non-functional Monero wallet address.

**Lateral movement** (`spread`): nmap scanning against SMB hosts (192.168.1[.]0/24 documented as target range).

**USB spreading**: Drops `autorun.inf` pointing to `SystemHelper.py` on removable media.

**SCADA** (`scada_attack`): Invokes external module: `python scada_commander.py --command shutdown`. The module was not recovered. Port 502 (Modbus) referenced in IOC context.

### 5. Anti-Forensics / Evasion Techniques

- Defender evasion via `Set-MpPreference` and registry modifications
- Self-modification via `evolve_bot()` sending source to LLM
- `polymorph_virus()` delegating mutation to LLM
- Duplicate module imports (socket, json, re, hashlib, random each imported twice in Build 3)
- Use of legitimate services (Telegram, OpenRouter) for C2 to blend with normal traffic

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `192[.]168[.]1[.]0`)

### File System

| Platform | Path/Name | Hash (SHA256) | Description |
|----------|-----------|---------------|-------------|
| Windows | Build 1 (.pyc) | 7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e | Initial .pyc, 59,843 bytes, 8 capabilities |
| Windows | neural_override_v3.py (.pyc) | e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9 | Build 2, 57,727 bytes, 19 capabilities |
| Windows | neural_override_v9.2.py / v9.3.py | cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0 | Build 3, 79,887 bytes, 61 functions |
| Windows | neural_override_v9.py (.pyc) | fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1 | Build 4, 127,373 bytes |
| Windows | NeuralOverride.exe | bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d | Build 5, PE32+ x86-64, 214,234,082 bytes, PyInstaller 6.x |
| Windows | neural_override_v3.py (.pyc) | 5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657 | Build 6, 55,729 bytes, v3 rollback |
| Windows | SystemHelper.py / .exe | — | Persistent copy dropped to multiple paths |
| Windows | SystemHelper_backup.py | — | Self-restoration copy in %TEMP% |
| Windows | key.enc | — | Ransomware AES key wrapped with RSA public key |
| Windows | autorun.inf | — | USB spreading, points to SystemHelper.py |
| Windows | scada_commander.py | — | SCADA attack module (not recovered) |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | api[.]telegram[.]org | Primary C2 (Telegram Bot API polling) |
| Domain | openrouter[.]ai | LLM endpoint for autopilot attack planning |
| Domain | manybot[.]io | Telegram webhook service |
| Telegram Bot | @Skibidi_16_bot (ID 7122631458) | RAT C2 bot |
| Telegram Token | 7122631458:AAG9EWA4[REDACTED] | Bot authentication token (partially redacted) |
| Telegram Chat ID | 5841362765 | Operator chat ID |
| Telegram User | @Xakmee | Operator account |
| Telegram Channel | @Vsom_Cheat_Crark_Meln | Operator channel |
| OpenRouter Account | user_3CD8sdjJ7nNeLOGEDUrLU8B52WF | LLM API account |
| OpenRouter Key | sk-or-v1-d72076961[REDACTED] | LLM API key (partially redacted) |
| Port | 502 | Modbus (SCADA targeting) |
| Port | 20000 | Infrastructure scanning |

### Behavioral

- **Autopilot beacon:** Python process making HTTPS requests to both `api[.]telegram[.]org` and `openrouter[.]ai` from the same host, approximately every 300 seconds.
- **Persistence artifacts:** Registry key `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper`; scheduled tasks `SystemHelper` and `SystemHelperPeriodic`; Windows service `SystemHelper`.
- **Ransomware indicators:** Files renamed with `.encrypted` extension; `key.enc` written to disk.
- **SCADA indicator:** Process creation of `python scada_commander.py --command shutdown`.

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1059.006 | Python | RAT core written in Python; .py/.pyc and PyInstaller delivery |
| T1102 | Web Service | Telegram Bot API and OpenRouter used as C2 channels |
| T1071.001 | Web Protocols | HTTPS to api[.]telegram[.]org and openrouter[.]ai for C2 |
| T1547.001 | Registry Run Keys / Startup Folder | HKCU Run key and shell:startup folder persistence |
| T1053.005 | Scheduled Task | SystemHelper and SystemHelperPeriodic scheduled tasks |
| T1543.003 | Windows Service | SystemHelper service set to auto-start |
| T1486 | Data Encrypted for Impact | RSA-2048/AES-256 ransomware targeting user files |
| T1555.003 | Credentials from Web Browsers | Chrome Login Data SQLite extraction |
| T1562.001 | Disable or Modify Tools | Set-MpPreference to disable Defender components |
| T1498 | Network Denial of Service | start_ddos flood capability |
| T1496 | Resource Hijacking | XMRig cryptominer deployment |
| T1046 | Network Service Discovery | nmap SMB scanning for lateral movement |
| T1021.002 | SMB/Windows Admin Shares | Lateral movement via SMB |
| T1091 | Replication Through Removable Media | autorun.inf USB spreading |

## Impact Assessment

Neural Override is a low-sophistication but feature-rich RAT from a single developer using AI tools to accelerate development. The direct impact is limited by several factors: the free-tier LLM API, a non-functional Monero wallet, an unrecovered SCADA module, and Chrome credential theft that does not perform DPAPI decryption. However, the malware demonstrates a novel and concerning pattern — using an LLM to autonomously plan and execute attacks at runtime. The autopilot loop that delegates tactical decisions to a language model, and the self-modification capability via `evolve_bot()`, represent an emerging threat model where malware can adapt its behavior without developer intervention.

## Detection & Remediation

> **Note:** Domain values in this section are written in their real (non-defanged) form for direct copy-paste into firewall rules, proxy blocks, and detection queries.

### Immediate Detection

- Search process creation logs for `SystemHelper` in schtasks or reg.exe command lines.
- Search for `scada_commander.py` in process creation events.
- Query proxy/firewall logs for outbound HTTPS to `api.telegram.org` containing `/bot7122631458:` in the URI path.
- Search for the registry key `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper`.
- Scan file systems for the six SHA-256 hashes listed in the IOC table.

### Remediation

1. **Containment:** Block outbound access to `api.telegram.org` and `openrouter.ai` at the proxy/firewall for affected hosts.
2. **Eradication:** Remove `SystemHelper.py`/`.exe` from all persistence locations (System32, drivers, Temp, Tasks, Startup folder); delete the registry Run key; remove scheduled tasks `SystemHelper` and `SystemHelperPeriodic`; remove the `SystemHelper` Windows service.
3. **Recovery:** Restore `.encrypted` files from backup (the RSA private key is generated locally and may be recoverable from memory or the key.enc file if the malware is caught early).
4. **Credential rotation:** Rotate all credentials stored in Chrome on affected systems (note: DPAPI-encrypted values may not have been fully compromised, but assume they were).
5. **Re-enable Defender:** Restore `Set-MpPreference` settings and verify real-time protection is active.

### Long-Term Hardening

- Monitor for Python processes making dual outbound connections to messaging APIs and LLM endpoints.
- Implement application allowlisting to prevent unauthorized Python execution.
- Disable autorun on removable media via Group Policy.
- Monitor for `Set-MpPreference` execution by non-administrative processes.
- Consider blocking or alerting on OpenRouter and similar free LLM API endpoints from production systems.

## Detection Rules

These detections target Neural Override's distinctive artifacts: the SystemHelper persistence name, the scada_commander.py invocation, Telegram bot token in C2 traffic, and characteristic strings in the Python RAT source/compiled files. Compiles does not equal fires -- verify each rule against your telemetry pipeline.

### Sigma: Neural Override SystemHelper Persistence
Detects the RAT installing persistence via schtasks or reg.exe using the distinctive "SystemHelper" name with task-creation or Run-key keywords.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check failed due to environment issue (MITRE ATT&CK data download blocked by proxy, not a rule defect); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. No fitting pipeline for schema mapping. Values are real (not defanged). Confidence downgraded to medium: "SystemHelper" is a plausible name for legitimate OEM utilities; the schtasks/reg combination narrows but does not eliminate benign collisions. -->
```yaml
title: Neural Override RAT SystemHelper Persistence
id: 8e3a1f4b-6d2c-4e9a-b7f1-3c5d8a0e2f9b
status: experimental
description: >
    Detects the Neural Override RAT installing persistence via scheduled tasks
    or registry run keys using the distinctive SystemHelper name, as documented
    by Unit 42.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/03
tags:
    - attack.t1053.005
    - attack.t1547.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_schtasks:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains|all:
            - 'SystemHelper'
            - '/create'
    selection_reg:
        Image|endswith: '\reg.exe'
        CommandLine|contains|all:
            - 'SystemHelper'
            - 'CurrentVersion\Run'
    condition: selection_schtasks or selection_reg
falsepositives:
    - Legitimate software using the SystemHelper name for scheduled tasks or run keys
level: medium
```

### Sigma: Neural Override SCADA Commander Execution
Detects execution of the RAT's scada_commander.py module with its distinctive `--command` argument pattern.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. The scada_commander.py filename is highly distinctive and unlikely in legitimate use. -->
```yaml
title: Neural Override SCADA Commander Execution
id: 2b7d9e1a-4f3c-5a8b-c6d0-1e2f3a4b5c6d
status: experimental
description: >
    Detects execution of the Neural Override RATs scada_commander.py module
    with its distinctive command-line pattern, as reported by Unit 42.
references:
    - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
author: Actioner
date: 2026/12/03
tags:
    - attack.t1059.006
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains|all:
            - 'scada_commander.py'
            - '--command'
    condition: selection
falsepositives:
    - Legitimate SCADA administration scripts with similar naming
level: critical
```

### Snort: Neural Override Telegram Bot C2 Traffic
Detects outbound HTTP to the Telegram Bot API using the specific bot ID 7122631458 associated with Neural Override.
**Status:** compile ⚠️ uncompiled (structural check only) · confidence: high
<!-- audit: Snort is not installed in this environment. Rule uses http_header and http_uri sticky buffers (Snort 3 syntax) but comma-delimited flow keyword ("flow:established,to_server") follows Snort 2 convention. Both forms are accepted by Snort 3; no blocking issue. Structural review: semicolons, flow, sid, rev all present. Bot ID 7122631458 is highly specific. -->
```snort
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Telegram Bot API C2 Communication"; flow:established,to_server; http_header; content:"api.telegram.org", fast_pattern; http_uri; content:"/bot7122631458:"; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created 2026-12-03; sid:2100001; rev:1;)
```

### Suricata: Neural Override Telegram Bot C2 Traffic
Detects outbound HTTP to the Telegram Bot API using the specific bot ID 7122631458 in the URI path.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T -S exit 0. Uses dot-notation sticky buffers (http.host, http.uri). Bot ID is highly specific to this campaign. Values are real (not defanged). -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Neural Override RAT Telegram Bot API C2 Communication"; flow:established,to_server; http.host; content:"api.telegram.org"; http.uri; content:"/bot7122631458:"; fast_pattern; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/; metadata:author Actioner, created_at 2026-12-03; sid:2200001; rev:1;)
```

### YARA: Neural Override Python RAT File Detection
Detects Neural Override RAT Python scripts and compiled binaries by characteristic strings including banner text, function names, Telegram bot identifiers, and persistence artifacts.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: yarac exit 0. Test file was a Write-tool-generated fabricated file containing planted strings, not a real malware sample; "sample: fired" claim removed accordingly. Quiet on negative (benign Python). Strings sourced from Unit 42 published function names and identifiers. Condition requires banner+functions, bot+function, operator+function, or functions+persistence combinations to minimize FP. -->
```yara
rule Malware_NeuralOverride_Python_RAT
{
    meta:
        description = "Detects Neural Override AI-powered Python RAT by distinctive strings found across builds"
        author = "Actioner"
        date = "2026-12-03"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash1 = "7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e"
        hash2 = "e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9"
        hash3 = "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0"
        hash4 = "fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1"
        hash5 = "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d"
        hash6 = "5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657"
        severity = "critical"

    strings:
        $banner1 = "NEURAL OVERRIDE" ascii nocase
        $banner2 = "AI COMMANDER" ascii nocase
        $func1 = "autopilot_loop" ascii
        $func2 = "scada_attack" ascii
        $func3 = "evolve_bot" ascii
        $func4 = "polymorph_virus" ascii
        $func5 = "start_ransomware" ascii
        $func6 = "bypass_av" ascii
        $func7 = "get_chrome_passwords" ascii
        $func8 = "install_persistence" ascii
        $bot1 = "Skibidi_16_bot" ascii
        $bot2 = "7122631458" ascii
        $oper = "5841362765" ascii
        $persist1 = "SystemHelper" ascii
        $persist2 = "SystemHelperPeriodic" ascii
        $ai1 = "openrouter" ascii nocase
        $ai2 = "DialoGPT-medium" ascii

    condition:
        (1 of ($banner*) and 2 of ($func*)) or
        (1 of ($bot*) and 1 of ($func*)) or
        ($oper and 1 of ($func*)) or
        (3 of ($func*) and 1 of ($persist*)) or
        (1 of ($ai*) and 2 of ($func*) and 1 of ($persist*))
}
```

## Lessons Learned

This case demonstrates the emerging convergence of commodity RAT development with LLM-assisted autonomous decision-making. While Neural Override is relatively unsophisticated — a single developer using free-tier infrastructure, with several non-functional features (truncated Monero wallet, unrecovered SCADA module, no DPAPI decryption) — the autopilot architecture is a template that more capable actors will refine. Defenders should prepare for malware that adapts its behavior based on LLM-generated plans, complicating signature-based detection. The use of Telegram and OpenRouter as C2 channels highlights the challenge of detecting abuse of legitimate web services; dual outbound connections from a Python process to both a messaging API and an LLM endpoint should be treated as a high-fidelity hunting lead, even when neither service is individually suspicious.

## Sources

- [Unit 42 — Neural Override: AI-Orchestrated, Telegram-Based Python RAT](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) — primary technical analysis of all six builds, IOCs, and capability assessment
- [PaloAltoNetworks/Unit42-timely-threat-intel (GitHub)](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-09-15-Neural-Override-AI-Orchestrated-RAT.txt) — structured IOC file with hashes and network indicators
- Unit 42 cites CISA advisory AA26-231A for context on AI-generated PLC exploitation scripts; a direct URL for this advisory was not published in the source material and the CISA advisories index (`https://www.cisa.gov/news-events/cybersecurity-advisories`) does not resolve to it

---
*Report generated by Actioner*
