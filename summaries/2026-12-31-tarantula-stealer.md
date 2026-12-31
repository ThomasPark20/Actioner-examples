# Technical Analysis Report: Tarantula Stealer (2026-12-31)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-31
Version: 1.0 (FINAL)
<!-- revision: critic verdict READY; no changes required; finalized -->

## Executive Summary

Tarantula Stealer is a Windows info-stealer sold as Malware-as-a-Service (MaaS) through a Next.js panel behind Cloudflare, advertised on Telegram. Pricing is $185/month (Premium) or $1,000 lifetime, paid in cryptocurrency. The malware employs a two-stage architecture: an obfuscated .NET loader with hand-rolled AES-192-CBC encryption drops a native x86-64 MinGW-w64 binary (~3.9 MB) into a hidden directory. The second stage harvests credentials from approximately 30 Chromium-based browsers and Firefox, Discord tokens, Steam/Telegram/Riot/Epic sessions, clipboard data, and desktop screenshots before exfiltrating everything as `tarantula.zip` via multipart POST to `/api/ingest` on the operator panel.

Each build is re-randomized (identifiers re-obfuscated, payload re-encrypted), so static file hashes differ across builds. However, distinctive behavioral patterns, file artifacts (staging directory prefixes, mutex name, Portuguese-language strings), and network indicators (panel domain, exfiltration endpoint, geolocation reconnaissance sequence) provide viable detection surfaces. Portuguese status strings ("abortando", "gravados", "enviando") suggest a Brazilian developer. The analyzed builds implement no persistence mechanism -- the stealer executes once and exits after exfiltration. A potential codebase lineage connection to "Elysian" stealer is noted by multiple analysts based on staging directory naming patterns.

## Background: Windows Info-Stealer MaaS Landscape

Tarantula Stealer enters a crowded Windows info-stealer market alongside established families like RedLine, Raccoon, Vidar, and Lumma. It differentiates through its self-service builder panel (Next.js behind Cloudflare), per-build re-randomization that defeats hash-based signatures, and a comprehensive target list spanning browsers, messaging platforms, and gaming clients. The "FUD" (Fully UnDetectable) claim made in its marketing covers only static signature evasion against Windows Defender on Windows 10/11, not behavioral or network-based detection. A 24-hour free trial is offered to prospective buyers. The panel includes a shop, builder, live log dashboards, and Telegram integration.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-20 | Panel domain `stealer[.]xyz` registered |
| 2026-12-24 | ThreatMon publishes initial analysis (TTI-MA-002) |
| 2026-12-27 | GBHackers publishes companion article |
| 2026-12-28 | `stealer[.]xyz` observed returning Cloudflare error 525 (SSL handshake failed) |
| 2026-12-29 | Additional analysis from ViriBack and ThreadLinqs with expanded IOC lists |

## Root Cause: Social Engineering / Fake Game Downloads

Initial delivery is through lure archives disguised as popular games -- observed lure names reference PUBG: Battlegrounds, Gears of War: E-Day, and CODE VEIN II. Users are socially engineered (likely via Telegram and gaming forums) into executing the malicious payload. One observed delivery archive was `slink.zip` containing `slinky (2).exe`. The stealer relies on user execution (T1204.002) rather than exploiting a software vulnerability.

## Technical Analysis of the Malicious Payload

### 1. Stage One: Obfuscated .NET Loader

The first stage is an obfuscated .NET binary characterized by:
- **Two .NET framework references** with random namespace naming
- **High entropy** (~8.0), consistent with encrypted/compressed embedded resources
- **Two embedded resources**, one approximately 4 MB (the encrypted stage-two payload)
- **Hand-rolled AES-192-CBC implementation** that avoids Windows crypto APIs -- fingerprinted by round-constant table, Galois-field-derived S-box, InvMixColumns multipliers (14, 11, 13, 9), and reduction polynomial 0x11B
- **Static key and IV byte arrays** enabling analysts to decrypt the payload statically without execution
- **Single-byte configuration value** also embedded

The loader performs a TCP reachability check against a configured host (up to 30 attempts) before proceeding. If no reply is received, execution stops -- this defeats network-isolated sandboxes. It also checks system uptime and sleeps on freshly booted machines (defeating short-lived dynamic analysis). Configuration for the second stage is passed via environment variables rather than files. In one observed sample, process injection into `notepad.exe` was used as the execution mechanism.

### 2. Stage Two: Native x86-64 Credential Harvester

The decrypted payload is an unpacked native x86-64 PE (~3.9 MB) compiled with MinGW-w64. It is dropped into a newly created hidden directory under a random name and launched. Known masquerade binary names include:
- `wuauclt.exe` (mimics Windows Update AutoUpdate Client)
- `WUAssistant.exe` (mimics Windows Update Assistant)
- `taskhostw.exe` (mimics Task Host Window)
- `winupdsvc.exe` (mimics Windows Update Service)

Staging directories use distinctive prefixes: `eni_dump_*` and `elysian_tmp_*` (the latter suggesting Elysian codebase lineage), typically created under `%TEMP%`. A mutex `Local\ChromeKeyBrowserDump` is used. Additionally, `chrome_key.dll` and `test_dump.exe` have been associated with the stealer.

**Data collection targets:**
- **Browsers (~30 Chromium-based + Firefox):** Saved passwords, cookies, history, autofill data, downloads, bookmarks -- decrypted via DPAPI and AES-GCM
- **Discord:** Token extraction and live validation via Discord `/users/@me` API
- **Messaging/Gaming:** Steam sessions, Telegram `tdata` folder, Riot Games sessions, Epic Games sessions
- **System:** Hardware details, running processes, installed software, Windows license key, clipboard contents, desktop screenshot

### 3. C2 Infrastructure

- **Operator panel domain:** `stealer[.]xyz` (registered 2026-12-20, served via Cloudflare)
- **Inferred panel IP:** `31[.]57[.]147[.]67` (from panel content and TLS certificate; not directly confirmed via sample network traffic)
- **Panel technology:** Next.js application behind Cloudflare with Telegram bot integration
- **Exfiltration endpoint:** `/api/ingest` (multipart form-data POST)
- **Exfiltration archive:** `tarantula.zip`
- **Optional secondary exfil:** Telegram Bot API (operator-configured)

### 4. Platform-Specific Behavior

#### Windows (sole target)

The stealer targets Windows exclusively. Drop locations for the stage-two binary include user-writable paths: `AppData`, `ProgramData`, `Users\Public`, `Downloads`, and `Windows\Temp`. The hidden directory attribute (T1564.001) is set on the drop directory to avoid casual discovery. No persistence mechanism is implemented -- the stealer is a one-shot operation that exits after upload.

### 5. Anti-Forensics / Evasion Techniques

- **Network isolation detection:** TCP ping to configured host up to 30 times; exits silently if unreachable (defeats sandboxes without internet)
- **Uptime check:** Sleeps on freshly booted systems (defeats short-lived VMs)
- **VM detection:** Checks registry keys, drivers, services, and named pipes associated with VirtualBox, VMware, and QEMU (specific values not publicly documented)
- **Debugger detection:** Checks for attached debugger and aborts if detected
- **Per-build re-randomization:** Each build from the panel gets re-obfuscated identifiers and re-encrypted payload, ensuring unique file hashes
- **Process masquerading:** Stage-two binary uses names of legitimate Windows system binaries
- **Environment variable configuration:** Panel URL is kept out of the stage-two file; configuration passed via environment variables

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1[.]2[.]3[.]4`)

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| Tarantula Stealer Builder | Premium / Lifetime | MaaS panel generating per-build unique loaders |

### File System

| Platform | Path / Name | Hash (SHA256) | Description |
|----------|-------------|---------------|-------------|
| Windows | (hidden dir, random name) | `e75d8d0636777aaf6be7d1e278941880a321e1190b451162e508ad29190f7b74` | One analyzed sample (hashes change per build) |
| Windows | `wuauclt.exe` / `WUAssistant.exe` / `taskhostw.exe` / `winupdsvc.exe` | varies per build | Stage-two masquerade binary names |
| Windows | `slinky (2).exe` in `slink.zip` | varies | Observed delivery payload |
| Windows | `%TEMP%\eni_dump_*` | N/A | Credential staging directory pattern |
| Windows | `%TEMP%\elysian_tmp_*` | N/A | Credential staging directory pattern (Elysian lineage) |
| Windows | `chrome_key.dll` | varies | Associated DLL artifact |
| Windows | `test_dump.exe` | varies | Associated test/debug artifact |
| Windows | `tarantula.zip` | varies | Exfiltration archive containing all stolen data |
| Windows | Mutex: `Local\ChromeKeyBrowserDump` | N/A | Mutex created during browser credential dump |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | `stealer[.]xyz` | Operator panel domain (registered 2026-12-20) |
| IP | `31[.]57[.]147[.]67` | Inferred panel IP (from TLS cert; not directly observed in traffic) |
| URL Pattern | `hxxps://<panel>/api/ingest` | Exfiltration endpoint (multipart form-data POST) |
| Domain | `ip-api[.]com` | Geolocation lookup service |
| Domain | `api[.]ipify[.]org` | Public IP lookup service |
| URL Pattern | `hxxps://discord[.]com/api/v*/users/@me` | Discord token validation |
| Service | Telegram Bot API | Optional secondary exfiltration channel |

### Behavioral

- .NET managed process creates a hidden directory, writes a native x86-64 PE into it, and executes it
- Non-browser process accesses Chromium/Firefox credential stores (Login Data, Cookies, Web Data SQLite files) and Telegram `tdata` directory
- Sequential outbound requests to `ip-api[.]com`, `api[.]ipify[.]org`, and Discord `/users/@me` within a short time window
- Multipart form-data POST containing `tarantula.zip` to `/api/ingest` shortly after the reconnaissance sequence
- TCP connectivity probe (up to 30 attempts) during early execution
- Process creates staging directories with `eni_dump_` or `elysian_tmp_` prefixes under `%TEMP%`
- Mutex `Local\ChromeKeyBrowserDump` created during browser credential harvesting
- Portuguese-language status strings in process memory: "abortando", "gravados", "nenhuma sessao", "enviando", "fim"

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1204.002 | User Execution: Malicious File | Lure archives disguised as games prompt user execution |
| T1036.005 | Masquerading: Match Legitimate Name or Location | Stage-two binary uses Windows system binary names (wuauclt.exe, taskhostw.exe) |
| T1027.013 | Obfuscated Files or Information: Encrypted/Encoded File | .NET loader encrypts stage-two payload with AES-192-CBC |
| T1140 | Deobfuscate/Decode Files or Information | Loader decrypts stage-two payload at runtime |
| T1564.001 | Hidden Artifacts: Hidden Files and Directories | Stage-two dropped into directory with hidden attribute |
| T1497.001 | Virtualization/Sandbox Evasion: System Checks | Checks for VirtualBox, VMware, QEMU via registry/drivers/services/pipes |
| T1497.003 | Virtualization/Sandbox Evasion: Time Based Evasion | Uptime check with forced sleep on fresh boot |
| T1622 | Debugger Evasion | Checks for attached debugger and aborts |
| T1055 | Process Injection | Observed injection into notepad.exe in one loader sample |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Harvests ~30 Chromium-based browsers and Firefox profiles |
| T1539 | Steal Web Session Cookie | Extracts browser cookies via DPAPI/AES-GCM decryption |
| T1528 | Steal Application Access Token | Discord token extraction and validation via API |
| T1217 | Browser Information Discovery | Enumerates browser history, bookmarks, downloads, autofill |
| T1082 | System Information Discovery | Collects hardware details, Windows license, installed software |
| T1057 | Process Discovery | Enumerates running processes |
| T1518 | Software Discovery | Inventories installed software |
| T1614 | System Location Discovery | Geolocation via ip-api[.]com and ipify |
| T1005 | Data from Local System | Collects Steam, Telegram tdata, Riot, Epic sessions |
| T1113 | Screen Capture | Takes desktop screenshot |
| T1115 | Clipboard Data | Captures clipboard contents |
| T1560 | Archive Collected Data | Packages stolen data as tarantula.zip |
| T1071.001 | Application Layer Protocol: Web Protocols | C2 communication via HTTPS to panel |
| T1567 | Exfiltration Over Web Service | Uploads archive via multipart POST to /api/ingest |
| T1016 | System Network Configuration Discovery | Public IP enumeration via ipify |

## Impact Assessment

Tarantula Stealer poses a significant credential theft risk to Windows users, particularly those targeted via gaming community social engineering. The breadth of data collection (30+ browsers, 5 application session types, system reconnaissance, screenshots, clipboard) enables comprehensive account takeover. The MaaS model with self-service builder lowers the barrier for operators. However, the lack of persistence limits impact to a single-shot exfiltration per execution. The per-build re-randomization specifically targets hash-based AV signatures, though behavioral and network detection patterns remain stable across builds.

## Detection & Remediation

### Immediate Detection

**Check for staging directories:**
```
dir /s /a:h %TEMP%\eni_dump_* 2>nul
dir /s /a:h %TEMP%\elysian_tmp_* 2>nul
```

**Check for masquerade binaries in user-writable paths:**
```
where /R %APPDATA% wuauclt.exe WUAssistant.exe taskhostw.exe winupdsvc.exe 2>nul
where /R %PROGRAMDATA% wuauclt.exe WUAssistant.exe taskhostw.exe winupdsvc.exe 2>nul
where /R %PUBLIC% wuauclt.exe WUAssistant.exe taskhostw.exe winupdsvc.exe 2>nul
```

**Check for the mutex (requires Sysinternals handle.exe):**
```
handle.exe -a ChromeKeyBrowserDump 2>nul
```

**Check proxy/firewall logs for exfiltration pattern:**
```
Search for POST requests to /api/ingest with multipart/form-data content type,
especially preceded by requests to ip-api.com and api.ipify.org
```

### Remediation

1. **Containment:** Isolate affected endpoint; block `stealer[.]xyz` and `31[.]57[.]147[.]67` at the network perimeter
2. **Credential rotation:** Reset all browser-saved passwords for the affected user; revoke Discord, Steam, Telegram, Riot, and Epic sessions
3. **Token invalidation:** Force re-authentication for all web services where cookies may have been stolen
4. **Archive search:** Search proxy logs for outbound POSTs to `/api/ingest` to identify the exfiltration window and scope
5. **Endpoint cleanup:** Remove any files matching staging directory patterns; scan for remnant artifacts in AppData, ProgramData, Users\Public, Downloads, and Windows\Temp

### Long-Term Hardening

- Deploy application whitelisting to prevent execution of masquerade binaries from user-writable paths
- Monitor for non-browser processes accessing browser credential SQLite databases (note: this requires EDR with file access telemetry)
- Block or alert on the geolocation + Discord API + exfiltration sequence at the proxy level
- Educate users about fake game download social engineering, particularly in gaming communities and Telegram channels
- Consider deploying Sysmon with file event and process creation logging for the behavioral detection patterns described in this report

## Detection Rules

These detections target Tarantula Stealer's distinctive file artifacts (staging directories, masquerade binaries), network exfiltration pattern (/api/ingest with tarantula.zip), and the panel domain. Rules are PoC/advisory-specific (default altitude, strict leniency). Compiles does not equal fires -- verify each rule against your telemetry pipeline before production deployment.

### Sigma: Tarantula Stealer Masquerade Binary Execution from User-Writable Path

Detects execution of known Tarantula stage-two masquerade names (wuauclt.exe, WUAssistant.exe, taskhostw.exe, winupdsvc.exe) from non-system paths.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert --without-pipeline splunk 0, log_scale 0. splunk_windows pipeline 0 (schema-mapped). Masquerade names from ThreadLinqs IOC list. Filter excludes legitimate System32/SysWOW64 paths. FP risk: custom updater tools named identically in user paths — unlikely but possible for wuauclt.exe. -->
```yaml
title: Tarantula Stealer Masquerade Binary Execution from User-Writable Path
id: 7c3a1e9b-4f2d-48a6-b5c7-9e1d3f8a2b6c
status: experimental
description: >
    Detects execution of known Tarantula Stealer second-stage masquerade binary names
    (wuauclt.exe, WUAssistant.exe, taskhostw.exe, winupdsvc.exe) from user-writable
    directories rather than their legitimate system locations.
references:
    - https://threatmon.io/tarantula-stealer-malware-analysis/
    - https://gbhackers.com/tarantula-stealer-malware/
    - https://intel.threadlinqs.com/threat/TL-2026-9206
author: Actioner
date: 2026/12/31
tags:
    - attack.t1036.005
    - attack.t1204.002
logsource:
    category: process_creation
    product: windows
detection:
    selection_names:
        Image|endswith:
            - '\wuauclt.exe'
            - '\WUAssistant.exe'
            - '\taskhostw.exe'
            - '\winupdsvc.exe'
    filter_legit_paths:
        Image|startswith:
            - 'C:\Windows\System32\'
            - 'C:\Windows\SysWOW64\'
    condition: selection_names and not filter_legit_paths
falsepositives:
    - Custom Windows update utilities with matching names in non-standard paths
level: high
```

### Sigma: Tarantula Stealer Staging Directory Creation

Detects file creation in directories matching the distinctive `eni_dump_` or `elysian_tmp_` staging folder patterns used by Tarantula/Elysian stealer during credential harvesting.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert --without-pipeline splunk 0, log_scale 0. splunk_windows pipeline 0 (schema-mapped). Staging prefixes from ThreadLinqs IOC list. Very distinctive naming — low FP risk. -->
```yaml
title: Tarantula Stealer Staging Directory Creation
id: 2d8e4f1a-6b3c-49d5-a7e2-1c0f9d5b8a3e
status: experimental
description: >
    Detects creation of files in directories matching Tarantula Stealer staging
    folder naming patterns (eni_dump_ or elysian_tmp_ prefixes) typically created
    under TEMP directories during credential harvesting.
references:
    - https://threatmon.io/tarantula-stealer-malware-analysis/
    - https://intel.threadlinqs.com/threat/TL-2026-9206
author: Actioner
date: 2026/12/31
tags:
    - attack.t1005
    - attack.t1560
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|contains:
            - '\eni_dump_'
            - '\elysian_tmp_'
    condition: selection
falsepositives:
    - Unlikely; distinctive naming pattern specific to Tarantula/Elysian stealer family
level: high
```

### Sigma: Tarantula Stealer Exfiltration POST to /api/ingest

Detects HTTP POST with multipart/form-data to the `/api/ingest` endpoint used for Tarantula Stealer credential exfiltration. Scope to non-internal destinations to reduce FP from legitimate ingest APIs.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma convert --without-pipeline splunk 0, log_scale 0. /api/ingest is not globally unique — legitimate telemetry/analytics platforms may use this path. multipart/form-data constraint narrows scope. Confidence medium due to endpoint generality; pair with staging-directory or masquerade-binary Sigma rules for high-confidence correlation. -->
```yaml
title: Tarantula Stealer Exfiltration POST to /api/ingest
id: 9f5b2c8d-3a1e-47f6-b4d9-6e0c7a2f1d5b
status: experimental
description: >
    Detects HTTP POST requests to the /api/ingest endpoint used by Tarantula Stealer
    for exfiltrating collected credential archives to operator panels.
references:
    - https://threatmon.io/tarantula-stealer-malware-analysis/
    - https://gbhackers.com/tarantula-stealer-malware/
author: Actioner
date: 2026/12/31
tags:
    - attack.t1567
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection_method:
        cs-method: 'POST'
    selection_uri:
        cs-uri-stem|endswith: '/api/ingest'
    selection_content:
        cs-content-type|contains: 'multipart/form-data'
    condition: selection_method and selection_uri and selection_content
falsepositives:
    - Legitimate applications using /api/ingest as an endpoint with multipart form-data
level: medium
```

### Snort: Tarantula Stealer Exfiltration POST with tarantula.zip

Detects outbound HTTP POST to /api/ingest containing "tarantula.zip" in the request body, matching the stealer's exfiltration pattern.
**Status:** compile ⚠️ uncompiled (structural check only -- snort not installed)  · confidence: high
<!-- audit: structural check only; snort binary not available. Rule uses http service with http_method, http_uri, http_client_body sticky buffers. All options semicolon-terminated. flow:established,to_server present. SID in 2100000+ range. /actioner:setup installs snort for real compile check. -->
```snort
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Tarantula Stealer Exfiltration POST to /api/ingest"; flow:established,to_server; http_method; content:"POST"; http_uri; content:"/api/ingest", fast_pattern; http_client_body; content:"tarantula.zip"; classtype:trojan-activity; reference:url,threatmon.io/tarantula-stealer-malware-analysis/; reference:url,gbhackers.com/tarantula-stealer-malware/; metadata:author Actioner, created 2026-12-31; sid:2100001; rev:1;)
```

### Suricata: Tarantula Stealer Exfiltration POST with tarantula.zip

Detects outbound HTTP POST to /api/ingest containing "tarantula.zip" in the request body, using Suricata dot-notation sticky buffers.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0. Uses http protocol with http.method, http.uri, http.request_body dot-notation buffers. endswith on /api/ingest for precision. tarantula.zip in body is highly distinctive. -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Tarantula Stealer Exfiltration POST to /api/ingest with tarantula.zip"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/api/ingest"; endswith; fast_pattern; http.request_body; content:"tarantula.zip"; classtype:trojan-activity; reference:url,threatmon.io/tarantula-stealer-malware-analysis/; reference:url,gbhackers.com/tarantula-stealer-malware/; metadata:author Actioner, created_at 2026-12-31; sid:2200001; rev:1;)
```

### Suricata: DNS Query to Tarantula Stealer Panel Domain

Detects DNS queries for `stealer.xyz`, the known Tarantula Stealer operator panel domain.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0. Uses dns protocol with dns.query buffer. Domain registered 2026-12-20. May become stale if operators rotate domains; monitor for updated IOCs. Real value in rule (stealer.xyz), not defanged. -->
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to Tarantula Stealer Panel Domain stealer.xyz"; flow:to_server; dns.query; content:"stealer.xyz"; nocase; fast_pattern; classtype:trojan-activity; reference:url,threatmon.io/tarantula-stealer-malware-analysis/; reference:url,intel.threadlinqs.com/threat/TL-2026-9206; metadata:author Actioner, created_at 2026-12-31; sid:2200002; rev:1;)
```

### YARA: Tarantula Stealer Stage-Two Native PE

Detects the Tarantula Stealer second-stage native PE via a combination of Portuguese status strings, staging directory naming patterns, mutex name, and exfiltration indicators.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: yarac exit 0. Sample test not feasible (PE header + filesize > 1MB required; Write tool produces text, not binary). Strings sourced from ThreatMon analysis and ThreadLinqs IOC list. Condition requires PE header + filesize 1-10MB + multiple distinctive string clusters. Three alternative match paths: (1) 3+ Portuguese strings AND staging dir prefix, (2) mutex AND archive name AND network indicator, (3) 2+ Portuguese strings AND mutex AND API endpoint. Evasion: string obfuscation in future builds would defeat this rule — but current builds carry plaintext strings per source analysis. -->
```yara
rule Malware_Tarantula_Stealer_Stage2
{
    meta:
        description = "Detects Tarantula Stealer second-stage native PE via Portuguese status strings, staging directory patterns, mutex name, and exfil archive name"
        author = "Actioner"
        date = "2026-12-31"
        reference = "https://threatmon.io/tarantula-stealer-malware-analysis/"
        hash = "e75d8d0636777aaf6be7d1e278941880a321e1190b451162e508ad29190f7b74"
        severity = "high"
        tlp = "WHITE"

    strings:
        $pt1 = "abortando" ascii
        $pt2 = "gravados" ascii
        $pt3 = "nenhuma sessao" ascii
        $pt4 = "enviando" ascii
        $pt5 = "fim" ascii fullword

        $stg1 = "eni_dump_" ascii
        $stg2 = "elysian_tmp_" ascii

        $mtx = "ChromeKeyBrowserDump" ascii

        $exfil = "tarantula.zip" ascii
        $api = "/api/ingest" ascii

        $net1 = "ip-api.com" ascii
        $net2 = "api.ipify.org" ascii
        $net3 = "/users/@me" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 1MB and filesize < 10MB and
        (
            (3 of ($pt*) and 1 of ($stg*)) or
            ($mtx and $exfil and 1 of ($net*)) or
            (2 of ($pt*) and $mtx and $api)
        )
}
```

## Lessons Learned

1. **Per-build re-randomization defeats hash-based detection.** Info-stealer MaaS platforms increasingly offer per-build uniqueness. Defenders must prioritize behavioral and network-based detection over static hash matching for this family.

2. **Sandbox evasion is specifically targeted.** The TCP reachability gate (30 attempts), uptime check, and VM detection together form a layered anti-analysis strategy. Dynamic analysis environments need realistic network egress, non-trivial uptime, and bare-metal or hardened VM configurations to trigger the full execution chain.

3. **Distinctive artifacts survive re-randomization.** Despite hash randomization, the staging directory prefixes (`eni_dump_`, `elysian_tmp_`), Portuguese status strings, mutex name, exfiltration archive name, and the `/api/ingest` endpoint remain consistent across analyzed builds. These are the high-value detection anchors.

4. **One-shot stealers leave minimal forensic evidence.** The absence of persistence means traditional persistence-hunt queries (registry run keys, scheduled tasks) will not find this stealer. Detection must focus on the execution and exfiltration phases, not post-compromise persistence.

## Sources

- [ThreatMon - Tarantula Stealer Analysis](https://threatmon.io/tarantula-stealer-malware-analysis/) -- primary technical analysis blog post with behavioral indicators and detection guidance
- [ThreatMon - TTI-MA-002 Technical Report](https://threatmon.io/tarantula-stealer-a-self-service-two-stage-credential-stealer/) -- full report landing page (PDF behind download; contains hashes, AES key/IV, full ATT&CK mapping)
- [GBHackers - New Tarantula Stealer Malware](https://gbhackers.com/tarantula-stealer-malware/) -- companion article with behavioral detection opportunities
- [ThreadLinqs - TL-2026-9206](https://intel.threadlinqs.com/threat/TL-2026-9206) -- aggregated IOC list including hash, panel domain, IP, filenames, staging directories, mutex, and MITRE ATT&CK mapping
- [Mallory.ai - Tarantula Stealer](https://mallory.ai/malware/01a2b854-cfb9-76d2-8b3e-5f63898dd071) -- malware tracker entry with 22 tracked hashes and ATT&CK mapping
- [CyberSecurityNews - New Tarantula Stealer Malware](https://cybersecuritynews.com/new-tarantula-stealer-malware/) -- secondary reporting with IOC summary table

---
*Report generated by Actioner*
