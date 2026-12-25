# Technical Analysis Report: Lazarus Group BLINDINGCAN Backdoor Rewrite (2026-12-25)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-25
Version: 1.0

## Executive Summary

The Lazarus Group (also tracked as Hidden Cobra) has deployed a substantially rewritten variant of its BLINDINGCAN backdoor (also known as AIRDRY / ZetaNile) against organizations in Japan and the Philippines, with activity observed between September and December 2026. The new variant replaces the previous generation's RSA-2048/AES-128/HC-256 cryptographic stack with X25519 key agreement and ChaCha20 stream encryption, switches from WinINet to statically linked libcurl for C2 transport, and employs SysWhispers2-style indirect syscalls to evade endpoint detection. Alongside the backdoor, the actors deployed a custom tool for extracting Chrome and Edge App-Bound encryption keys via COM-based elevation service injection, the public ChromElevator tool, and a keylogger/clipboard capture plugin. Gen Digital's research provides 15 SHA-256 hashes, two C2 domains registered in August 2026, multiple distinctive encryption keys, and detailed behavioral artifacts that enable high-confidence detection.

## Background: BLINDINGCAN / AIRDRY / ZetaNile

BLINDINGCAN is a full-featured remote access tool attributed to the Lazarus Group, a North Korean state-sponsored threat actor. CISA first publicly documented it in August 2020 (MAR-10295134-1.v1, AR20-232A), linked to Operation Dream Job campaigns that lure targets with fake defense-contractor and aerospace job postings. The malware provides comprehensive remote access including file management, process control, reconnaissance, and plugin-based extensibility. The 2026 rewrite represents a significant evolution: the entire cryptographic layer, network transport, and anti-analysis techniques have been rebuilt, though the command set and operational workflow remain recognizable.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-08-19 | C2 domain coolinfo[.]online registered |
| 2026-08-27 | C2 domain directormanage[.]site registered |
| 2026-09-02 | Earliest artifact: WTSAPI32.dll proxy loader in `%APPDATA%\ngroks\` (Philippines machine) |
| 2026-11-09 | BdeUISrv.exe earliest artifact on primary Japan machine (`%LOCALAPPDATA%\DnsCache\`) |
| 2026-11-11 | Stager maps full backdoor into svchost; first keylogger build deployed |
| 2026-11-12 | OpenAI and DnsCache sideloading footholds established; ChromElevator executed; sleep interval changed from 30 to 60 minutes |
| 2026-11-13 | Older keylogger build deployed |
| 2026-11-16 | App-Bound key extraction tools (1.exe, 1.dll) and third keylogger variant deployed |
| 2026-11-18 | LINE sideloading foothold established (AES-256-CBC loader) |
| 2026-11-23 | PowerShell compiles window-enumeration helper DLL |
| 2026-12-13 to 2026-12-14 | Proxy loaders deployed on second Japan machine |

## Root Cause: Initial Access

The initial access vector for this specific campaign is not confirmed in the available reporting. However, Lazarus Group's BLINDINGCAN/Operation Dream Job campaigns historically use spearphishing with job-posting lure documents (defense, aerospace, cryptocurrency themes). The CISA AR20-232A report documents Word documents exploiting CVE-2017-0199 as the original delivery method. Gen Digital's analysis begins with the DLL sideloading footholds already in place, without recovering the initial delivery mechanism.

## Technical Analysis of the Malicious Payload

### 1. DLL Sideloading Proxy Loaders

The attackers place legitimate, digitally signed Windows executables in attacker-controlled directories under `%LOCALAPPDATA%` alongside malicious proxy DLLs that hijack known DLL imports:

| Host Executable | Directory | Malicious DLL | Payload Encryption |
|----------------|-----------|---------------|-------------------|
| wkspbroker.exe | `%LOCALAPPDATA%\OpenAI\` | wininet.dll | ChaCha20 |
| AppVShNotify.exe | `%LOCALAPPDATA%\DnsCache\` | sspicli.dll | ChaCha20 |
| AppVShNotify.exe | `%LOCALAPPDATA%\LINE\` | sspicli.dll | AES-256-CBC |

Additional loaders were found on a second Japan machine in `%LOCALAPPDATA%\Programs\Cache\` and `%LOCALAPPDATA%\VirtualStore\Cache\`, and on a Philippines machine in `%APPDATA%\ngroks\` (WTSAPI32.dll).

The ChaCha20 loaders use 20 rounds, block counter 0, an all-zero nonce, and the hardcoded key `I will be success in my work.NR` (followed by a null byte). The encrypted payload file is named `dotnet.dll` or `eutil.inf`. The AES-256-CBC loader uses statically linked OpenSSL EVP; its IV is the first 16 bytes of a 32-byte file header, and ciphertext starts at offset 0x20.

The loaders perform manual PE mapping: they allocate RWX memory via NtAllocateVirtualMemory, copy sections, apply relocations via ReadProcessMemory, and resolve imports with LoadLibraryA/GetProcAddress.

### 2. Service-Hosted Stager

The stager runs as a service inside `svchost.exe -k netsvcs -p` and maintains C2 contact while loading the full backdoor on demand. Its C2 handshake sequence uses the following command bytes:

| Byte | Function |
|------|----------|
| 0x51 | Key-exchange initiation (expects 0x51 response) |
| 0x1A | X25519 public key exchange (encrypted with hardcoded ChaCha20 key) |
| 0x19 | System metadata report |
| 0x5C | Poll for tasking (empty payload) |
| 0x0F | Sleep for N minutes |
| 0x13 | Exit |
| 0x1C | Download and load module (LZMA-compressed PE with 32-byte checksum) |

Encryption for the initial key exchange uses ChaCha20 with the hardcoded key `CeOu21OF24qC1e0MpN2Y51i4t6Y10kfC`. Once the X25519 handshake completes, the shared secret replaces this key for the remainder of the session.

The stager stores its configuration in System32 as NLS files:
- `C_27098.NLS` -- main config (encrypted with ChaCha20 key `xdeh1t0c4SI8h0oYqY3wE7I598Ges8QX`)
- `C_27099.NLS` -- sleep-until timestamp
- `C_27100.NLS` -- service name
- `C_27101.NLS` -- LSA DLL name
- `C_27102.NLS` -- .dat payload filename

### 3. Full Backdoor (New Generation)

The full backdoor is a 64-bit DLL delivered via stager command 0x1C. It supports 35 commands covering:

- **File operations** (1-9): chunked upload/download with optional random-data padding, compressed transfers, background file ops, timestamp manipulation, directory listing
- **Process operations** (10-14): hidden process creation with optional parent PID spoofing (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS), session-user execution, token duplication, process enumeration and termination
- **Control** (15-19): timed sleep (persisted to C_27099.NLS), config management, exit
- **Reconnaissance** (20-25): TCP connectivity test, cmd.exe command execution, 23 built-in admin tool emulations (schtasks, netstat, reg, net, sc, whoami, wmic, systeminfo), directory management, system report
- **Plugins** (27-32): encrypted PE loading from disk, 10 in-memory plugin slots, DLL injection into other processes, remote code execution via ZwWriteVirtualMemory/ZwCreateThreadEx
- **Persistence** (33): install as netsvc service or LSA security package
- **Handle operations** (34-35): close/list another process's file handles (used to unlock browser databases)

The backdoor uses statically linked libcurl instead of WinINet, with a hardcoded Chrome 91 User-Agent. Certificate and host verification are disabled. It employs 38 indirect syscall wrappers using a SysWhispers2-style hash with seed `0xA6E4E2FC` that jump to `syscall; ret` gadgets in ntdll.

### 4. C2 Infrastructure

| Attribute | Detail |
|-----------|--------|
| Domains | coolinfo[.]online, directormanage[.]site |
| URL path | `/main.php` |
| Method | HTTPS POST |
| Content-Type | `application/x-www-form-urlencoded` (body is JSON) |
| JSON keys | Random two-letter pairs, regenerated per request |
| Fixed marker value | `g9nr7xi5gh1P0DcY` |
| Session ID format | `29OU2AS1VEelqUxJ_%08x` (campaign ID + hex timestamp) |
| Campaign ID | `29OU2AS1VEelqUxJ` |
| Retry logic | 10 direct attempts, then system proxy fallback, 30-minute retry interval |
| Sleep wake triggers | New drive (status 5) or new user session (status 6), polled every 30 seconds |

The stager obtains the system default browser User-Agent via `ObtainUserAgentString`. Certificate errors are ignored.

### 5. Persistence Mechanisms

**Netsvc Service:**
- Display name: `Microsoft Diagnostics Toolset`
- Start type: Automatic
- Service type: Shared process
- Binary path: `svchost.exe -k netsvcs -p`
- ServiceDll: `<random 5 letters>ex.dll` in System32
- Failure action: restart after 2 minutes, failure count reset after 1 day
- The backdoor scans `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SvcHost` for netsvcs group members, selecting up to 20 names with no existing service key

**LSA Security Package:**
- Registry: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, value `Security Packages`
- DLL: random five-letter name appended to the Security Packages list
- At boot, lsass.exe loads the DLL; the stager then migrates its network activity into the winmgmt (WMI) service host

### 6. Credential Theft and Keylogging

**Custom App-Bound Key Tool (1.exe + 1.dll):**
- 1.exe accepts command-line arguments: `edge`, `chrome`, or `both`
- Starts the target browser if needed, identifies the main browser process, and injects 1.dll via CreateRemoteThread on LoadLibraryW
- 1.dll reads `app_bound_encrypted_key` from the browser's `Local State` file, checks the `APPB` prefix, and calls the browser's elevation service via COM to decrypt
- Chrome elevation service CLSID: `708860E0-F641-4611-8895-7D867DD3675B`
- Edge elevation service CLSID: `1FCBE96C-1697-43AF-9140-2897C7C69767`
- Results written to `%TEMP%\abk_chrome.txt` and `%TEMP%\abk_edge.txt`

**ChromElevator v0.20.0:** Public tool by xaitax targeting Chrome, Chrome Beta, Edge, Brave, and Avast Secure Browser. Collects cookies, passwords, payment cards, IBANs, and tokens. Its named pipe and object names imitate Edge (`msedge.sync.%u.%u`, `msedge.crashpad_%u_%04X`, `LOCAL\msedge_%u`).

**Keylogger Plugin (npu.dll / mscoree.dll):**
- Strings protected with RC4 (key `1OF24qC1`)
- Output files: `ThumbCaches.db` (keystrokes, IPs) and `ClipCaches.db` (clipboard)
- Log directory config: `C:\ProgramData\IconCaches.ini`
- Log XOR encryption key: `0xE3`

### 7. Anti-Forensics / Evasion Techniques

- **Indirect syscalls:** 38 wrappers using SysWhispers2-style hashing (seed `0xA6E4E2FC`) to resolve and jump to `syscall; ret` gadgets in ntdll, bypassing userland API hooks
- **String obfuscation:** RC4 over Base64 (key `1OF24qC1`) for all string literals
- **DLL sideloading:** Legitimate signed executables load malicious proxy DLLs from non-standard directories
- **In-memory execution:** Backdoor and plugins are reflectively loaded, never touching disk as executable files
- **NLS file masquerading:** Configuration files stored as Windows National Language Support codepage files in System32
- **Certificate pinning bypass:** TLS certificate and host verification disabled in libcurl
- **Handle closing:** Command 34 closes other processes' file handles to unlock browser databases for exfiltration
- **Parent PID spoofing:** Process creation with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS
- **Service migration:** Stager moves from lsass into the winmgmt service host to blend into legitimate service activity

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://`
> - Domains: `[.]` replacing dots
> - IP addresses: `[.]` replacing dots

### File System

| Platform | Hash (SHA-256) | Description |
|----------|---------------|-------------|
| Windows | `b0589ba662ed62472e8f27a72ee2b7ef0ec093a484b389687f14bf314a6227b4` | Proxy loader, ChaCha20 (OpenAI\wininet.dll) |
| Windows | `34817cd16f40fa603353445b1fcf0ad38349d6eba67305e6b657da60becb2393` | Proxy loader, ChaCha20 (DnsCache\sspicli.dll) |
| Windows | `6153ee1f6687b88f40d6b41e6885588662f1444360abd3b9f49bf769b2b63d4f` | Proxy loader, AES-256-CBC (LINE\sspicli.dll) |
| Windows | `ad3e15a6ecd1a8170351c160782ebba27be91b5ea7b321ab36eb50210e8ba6dc` | Proxy loader, ChaCha20 (second Japan machine) |
| Windows | `3af5231517cab5da9930b0cf5b78c834e7fe854310b1d7fd2609a776abc0d474` | Proxy loader, ChaCha20 (second Japan machine) |
| Windows | `b05b306636b59a8e6b615b2c33e420b024f6ed470b02840aa73903e3f409c564` | Proxy loader, ChaCha20 (Philippines, WTSAPI32.dll) |
| Windows | `5138d7c4a5cd2e934a098bc89af05c77878a73ccc8caf21e2415a81d15eb70a6` | Service-hosted stager (memory capture) |
| Windows | `78b8e4f228e7742d5f944de97025cdbd20f1294e50def820715048d552e5c123` | BLINDINGCAN new generation backdoor (memory capture) |
| Windows | `2405ae61e0ade76b5054ff91f4d609c50476ae4597da371496bca5572fd3b466` | BLINDINGCAN new generation backdoor (memory capture) |
| Windows | `5b2657c7274f5dd9713dc00bda902bfa81b55496c28f800034ee000d102df5f3` | Keylogger plugin (Intel\npu.dll) |
| Windows | `22b5650755037e9b1432e7fdf02eb68b0898796f6b092db9b9e33cb0427cea61` | Keylogger plugin, older build |
| Windows | `8e666f2a65191c4fe1edd378657022d80992398d4ccdb058bb41499299163d24` | Keylogger plugin (Intel\NPU\mscoree.dll) |
| Windows | `bc183e2088c4a3874c4048463dc5f6bda91399a6ad958eea3de5ccff49a9541a` | App-Bound key launcher (1.exe) |
| Windows | `65d9bad2a743038bf27ed8afde624a5de13cdf8e25fb4539e80e9b98e6aab1d3` | App-Bound key module (1.dll) |
| Windows | `91daa436bfef0bb7bd57350a97fa0e67000395ae937a0e1afe4dc264d80e619b` | ChromElevator v0.20.0 (memory capture) |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | coolinfo[.]online | C2 server (registered 2026-08-19) |
| Domain | directormanage[.]site | C2 server (registered 2026-08-27) |
| URL | hxxps://coolinfo[.]online/main.php | C2 endpoint |
| URL | hxxps://directormanage[.]site/main.php | C2 endpoint |

### Behavioral

- Signed executables (wkspbroker.exe, AppVShNotify.exe) running from `%LOCALAPPDATA%\OpenAI\`, `%LOCALAPPDATA%\DnsCache\`, `%LOCALAPPDATA%\LINE\`
- NLS files `C_27098.NLS` through `C_27102.NLS` created in `%SystemRoot%\System32\`
- Files `ThumbCaches.db` and `ClipCaches.db` created outside standard Windows Explorer cache directories
- Files `abk_chrome.txt` and `abk_edge.txt` in `%TEMP%\`
- Service with display name `Microsoft Diagnostics Toolset` in netsvcs group
- Modification of `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages` by non-system processes
- DLL names matching pattern `<5 random letters>ex.dll` in System32
- HTTPS POST to `/main.php` with JSON body containing the fixed marker `g9nr7xi5gh1P0DcY`
- `C:\ProgramData\IconCaches.ini` existence (keylogger log-directory config)

### Encryption Keys and Identifiers

| Artifact | Value | Context |
|----------|-------|---------|
| ChaCha20 session key | `CeOu21OF24qC1e0MpN2Y51i4t6Y10kfC` | Initial key exchange encryption |
| ChaCha20 config key | `xdeh1t0c4SI8h0oYqY3wE7I598Ges8QX` | Config file (C_27098.NLS) encryption |
| ChaCha20 loader key | `I will be success in my work.NR` | Proxy loader payload decryption |
| RC4 string key | `1OF24qC1` | String obfuscation (backdoor and keylogger) |
| Campaign marker | `g9nr7xi5gh1P0DcY` | Fixed value in C2 JSON body |
| Campaign ID | `29OU2AS1VEelqUxJ` | Session ID prefix |
| Syscall hash seed | `0xA6E4E2FC` | SysWhispers2-style indirect syscall resolution |

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1566.001 | Spearphishing Attachment | Historical initial access vector for Operation Dream Job campaigns |
| T1574.002 | DLL Side-Loading | wkspbroker.exe/wininet.dll, AppVShNotify.exe/sspicli.dll in attacker directories |
| T1036.005 | Match Legitimate Name or Location | Malicious DLLs named after legitimate Windows DLLs (wininet.dll, sspicli.dll) |
| T1543.003 | Windows Service | Persistence via netsvcs service "Microsoft Diagnostics Toolset" |
| T1547.002 | Authentication Package | LSA Security Package persistence in lsass.exe |
| T1055.001 | Dynamic-link Library Injection | DLL injection via CreateRemoteThread/RtlCreateUserThread on LoadLibraryW |
| T1055 | Process Injection | Code injection via ZwWriteVirtualMemory + ZwCreateThreadEx (remote thread injection) |
| T1134.004 | Parent PID Spoofing | PROC_THREAD_ATTRIBUTE_PARENT_PROCESS for hidden process creation |
| T1027 | Obfuscated Files or Information | RC4/Base64 string encryption, ChaCha20 config encryption, XOR keylogger logs |
| T1140 | Deobfuscate/Decode Files or Information | ChaCha20 and AES-256-CBC payload decryption by proxy loaders |
| T1056.001 | Keylogging | Keylogger plugin capturing keystrokes to ThumbCaches.db |
| T1115 | Clipboard Data | Clipboard capture to ClipCaches.db |
| T1555.003 | Credentials from Web Browsers | App-Bound encryption key extraction from Chrome/Edge via COM |
| T1071.001 | Web Protocols | HTTPS POST C2 to /main.php |
| T1573.001 | Symmetric Cryptography | X25519 key agreement + ChaCha20 session encryption |
| T1106 | Native API | 38 indirect syscall wrappers bypassing ntdll hooks; NtClose handle closing (command 34) to release browser database locks |
| T1074.001 | Local Data Staging | Config and payloads staged as NLS files in System32 |
| T1082 | System Information Discovery | System metadata collection and 23 built-in admin tool emulations |

## Impact Assessment

The rewritten BLINDINGCAN backdoor represents a significant capability upgrade for the Lazarus Group. The switch to X25519/ChaCha20 makes passive decryption infeasible and renders prior network signatures obsolete. The indirect syscall technique and in-memory-only execution bypass most endpoint detection products that hook ntdll. The browser credential theft capability (targeting App-Bound Encryption, a relatively recent Chrome security feature) demonstrates rapid adaptation to defensive improvements. At least three organizations were confirmed affected: one in the Philippines (September 2026) and two in Japan (November-December 2026). The full scope is unknown, as Gen Digital's visibility is limited to their customer base.

## Detection & Remediation

### Immediate Detection

```powershell
# Check for BLINDINGCAN NLS config files
Get-ChildItem -Path "$env:SystemRoot\System32\C_2709*.NLS" -ErrorAction SilentlyContinue

# Check for sideloading directories
$paths = @("$env:LOCALAPPDATA\OpenAI", "$env:LOCALAPPDATA\DnsCache", "$env:LOCALAPPDATA\LINE", "$env:LOCALAPPDATA\Programs\Cache", "$env:LOCALAPPDATA\VirtualStore\Cache", "$env:APPDATA\ngroks")
$paths | ForEach-Object { if (Test-Path $_) { Get-ChildItem $_ -Recurse } }

# Check for keylogger output files
Get-ChildItem -Path C:\ -Recurse -Include "ThumbCaches.db","ClipCaches.db" -ErrorAction SilentlyContinue | Where-Object { $_.DirectoryName -notlike "*\Microsoft\Windows\Explorer*" }

# Check for the malicious service
Get-Service | Where-Object { $_.DisplayName -eq "Microsoft Diagnostics Toolset" }

# Check for LSA Security Package modifications
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "Security Packages").("Security Packages")

# Check for App-Bound key extraction output
Get-ChildItem -Path $env:TEMP -Include "abk_chrome.txt","abk_edge.txt" -ErrorAction SilentlyContinue

# Check for keylogger config
Test-Path "C:\ProgramData\IconCaches.ini"
```

### Remediation

1. **Isolate** affected hosts immediately from the network
2. **Identify** all persistence mechanisms: check the netsvcs service registry entries and LSA Security Packages value
3. **Remove** the malicious service, LSA security package entry, and all files in the identified sideloading directories
4. **Delete** NLS config files (`C_27098.NLS` through `C_27102.NLS`) from System32
5. **Rotate** all credentials on affected systems, including browser-stored passwords, cookies, and tokens
6. **Block** the C2 domains (coolinfo[.]online, directormanage[.]site) at the DNS and proxy level
7. **Scan** all endpoints for the IOC file hashes listed above
8. **Review** browser elevation service usage and audit COM object access logs
9. **Collect** memory images from affected hosts before remediation for further analysis

### Long-Term Hardening

- Enable LSA protection (RunAsPPL) via `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL` to prevent unauthorized LSA security package loading
- Monitor and alert on `Security Packages` registry modifications
- Implement application whitelisting to prevent execution from non-standard `%LOCALAPPDATA%` subdirectories
- Deploy Sysmon with configuration covering DLL load events (EID 7) for sideloading detection
- Enable Windows Credential Guard to protect credential material
- Monitor for new services in the netsvcs group with unfamiliar names

## Detection Rules

The following rules detect the distinctive artifacts of the Lazarus BLINDINGCAN rewrite campaign. All rules target specific, campaign-unique indicators (file paths, encryption keys, service names, C2 infrastructure) rather than broad behavioral patterns. The primary caveat across all rules is that the C2 domains and campaign markers may rotate in future operations, so hash-based and behavioral detections should be maintained alongside IOC-specific rules.

### Sigma: BLINDINGCAN DLL Sideloading via Fake Application Directories

Detects execution of wkspbroker.exe or AppVShNotify.exe from attacker-controlled directories used in this campaign.
<!-- audit: compile-status=pass (sigma convert --without-pipeline -t splunk/log_scale both succeed); sigma check fails only on MITRE ATT&CK data fetch (network issue, not rule syntax); tags attack.t1574.002, attack.t1036.005; logsource category=process_creation product=windows; tested against Splunk and LogScale backends. -->

**Compile: pass | Confidence: high**

```yaml
title: BLINDINGCAN DLL Sideloading via Fake Application Directories
id: 7a3c1e4b-8d2f-4a6e-9b7c-1d5e8f0a3c2b
status: experimental
description: >
    Detects DLL sideloading patterns used by Lazarus Group's rewritten BLINDINGCAN
    backdoor, where legitimate signed executables (wkspbroker.exe, AppVShNotify.exe)
    are placed in attacker-controlled directories under LOCALAPPDATA to load
    malicious proxy DLLs (wininet.dll, sspicli.dll).
references:
    - https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
    - https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html
author: Actioner
date: 2026-12-25
tags:
    - attack.t1574.002
    - attack.t1036.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_wkspbroker:
        Image|endswith: '\wkspbroker.exe'
        Image|contains:
            - '\AppData\Local\OpenAI\'
            - '\AppData\Local\Programs\Cache\'
            - '\AppData\Local\VirtualStore\Cache\'
    selection_appvshnotify:
        Image|endswith: '\AppVShNotify.exe'
        Image|contains:
            - '\AppData\Local\DnsCache\'
            - '\AppData\Local\LINE\'
            - '\AppData\Local\Programs\Cache\'
            - '\AppData\Local\VirtualStore\Cache\'
    condition: selection_wkspbroker or selection_appvshnotify
falsepositives:
    - Legitimate installations of these applications in non-standard paths are unlikely but possible
level: high
```

### Sigma: BLINDINGCAN LSA Security Package Persistence (Supplementary Behavioral)

Detects non-system modification of the LSA Security Packages registry value used for lsass-based persistence. This is a supplementary behavioral rule -- it is not specific to BLINDINGCAN IOCs and should be used alongside the campaign-specific rules above. Expect false positives from legitimate security software (SSO agents, smart-card middleware, EDR products) that register LSA authentication or security packages.
<!-- audit: compile-status=pass (sigma convert --without-pipeline -t splunk/log_scale both succeed); logsource category=registry_set product=windows; filter excludes lsass.exe, services.exe, msiexec.exe, TiWorker.exe from System32/SysWOW64; tested against Splunk and LogScale backends. -->
<!-- revision: downgraded confidence high→medium per critic; behavioral rule, not IOC-specific; added FP caveats for SSO, smart-card, EDR -->

**Compile: pass | Confidence: medium**

```yaml
title: BLINDINGCAN LSA Security Package Persistence (Supplementary Behavioral)
id: 2b5d9e8f-3c4a-4b7d-8e6f-9a1c0d2e3f4b
status: experimental
description: >
    Supplementary behavioral detection: detects modification of the LSA Security
    Packages registry value, a persistence mechanism used by Lazarus Group's
    BLINDINGCAN backdoor to load a malicious DLL via lsass.exe at boot time.
    Not IOC-specific; use alongside campaign-specific rules for triage.
references:
    - https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
    - https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html
author: Actioner
date: 2026-12-25
tags:
    - attack.t1547.002
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|endswith: '\Control\Lsa\Security Packages'
    filter_legitimate:
        Image|startswith:
            - 'C:\Windows\system32\'
            - 'C:\Windows\SysWOW64\'
        Image|endswith:
            - '\lsass.exe'
            - '\services.exe'
            - '\msiexec.exe'
            - '\TiWorker.exe'
    condition: selection and not filter_legitimate
falsepositives:
    - Legitimate security software registering an LSA authentication package (SSO agents, smart-card middleware, EDR products)
level: medium
```

### Sigma: BLINDINGCAN NLS Configuration File Creation in System32

Detects creation of the specific NLS codepage files (C_27098 through C_27102) used by BLINDINGCAN for configuration storage.
<!-- audit: compile-status=pass (sigma convert --without-pipeline -t splunk/log_scale both succeed); logsource category=file_event product=windows; targets five exact filenames in System32; near-zero false positive rate as these are not legitimate Windows NLS codepage identifiers. -->

**Compile: pass | Confidence: high**

```yaml
title: BLINDINGCAN NLS Configuration File Creation in System32
id: 4d8e2f1a-6b3c-4e7d-9a5f-1c2b0d8e7f3a
status: experimental
description: >
    Detects creation of NLS files matching the naming pattern C_2709x.NLS in the
    System32 directory, used by BLINDINGCAN to store encrypted configuration,
    sleep timers, service names, and payload references.
references:
    - https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
    - https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html
author: Actioner
date: 2026-12-25
tags:
    - attack.t1027
    - attack.t1074.001
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|contains: '\System32\'
        TargetFilename|endswith:
            - '\C_27098.NLS'
            - '\C_27099.NLS'
            - '\C_27100.NLS'
            - '\C_27101.NLS'
            - '\C_27102.NLS'
    condition: selection
falsepositives:
    - Extremely unlikely; these are not legitimate Windows NLS codepage files
level: critical
```

### Sigma: BLINDINGCAN Malicious Service Installation

Detects Event ID 7045 (service installation) with the specific display name "Microsoft Diagnostics Toolset" used by BLINDINGCAN for netsvcs persistence.
<!-- audit: compile-status=pass (sigma convert --without-pipeline -t splunk/log_scale both succeed); logsource product=windows service=system; targets exact ServiceName match against Event ID 7045; Provider_Name filter ensures only SCM events. -->

**Compile: pass | Confidence: high**

```yaml
title: BLINDINGCAN Malicious Service with Microsoft Diagnostics Toolset Display Name
id: 5e9f3a2b-7c4d-4b8e-9a6f-2d1c0e3f4a5b
status: experimental
description: >
    Detects creation of a Windows service with the display name "Microsoft Diagnostics
    Toolset" in the netsvcs group, used by the Lazarus BLINDINGCAN backdoor for persistence
    via a svchost-hosted service DLL.
references:
    - https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
    - https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html
author: Actioner
date: 2026-12-25
tags:
    - attack.t1543.003
logsource:
    product: windows
    service: system
detection:
    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
        ServiceName: 'Microsoft Diagnostics Toolset'
    condition: selection
falsepositives:
    - No known legitimate Microsoft service uses this exact display name
level: critical
```

### Sigma: BLINDINGCAN Keylogger Output File Creation

Detects creation of ThumbCaches.db or ClipCaches.db outside standard Windows cache directories.
<!-- audit: compile-status=pass (sigma convert --without-pipeline -t splunk/log_scale both succeed); logsource category=file_event product=windows; filter excludes the legitimate Windows Explorer thumbcache directory; note that legitimate Windows files use lowercase "thumbcache_NNN.db" (singular, with size suffix), not "ThumbCaches.db". -->

**Compile: pass | Confidence: high**

```yaml
title: BLINDINGCAN Keylogger Output File Creation
id: 6f0a4b3c-8d5e-4c9f-0b7a-3e2d1f4a5b6c
status: experimental
description: >
    Detects creation of ThumbCaches.db or ClipCaches.db files outside standard
    Windows cache directories, which are used by the BLINDINGCAN keylogger plugin
    to store captured keystrokes and clipboard data.
references:
    - https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
    - https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html
author: Actioner
date: 2026-12-25
tags:
    - attack.t1056.001
    - attack.t1115
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|endswith:
            - '\ThumbCaches.db'
            - '\ClipCaches.db'
    filter_legit_thumbcache:
        TargetFilename|contains: '\AppData\Local\Microsoft\Windows\Explorer\'
    condition: selection and not filter_legit_thumbcache
falsepositives:
    - Windows stores legitimate thumbcache files (thumbcache_*.db) in Explorer directories but not ThumbCaches.db or ClipCaches.db
level: high
```

### Sigma: BLINDINGCAN App-Bound Key Extraction Tool Output

Detects creation of the App-Bound encryption key extraction result files written by the BLINDINGCAN browser credential tool.
<!-- audit: compile-status=pass (sigma convert --without-pipeline -t splunk/log_scale both succeed); logsource category=file_event product=windows; targets exact filenames abk_chrome.txt and abk_edge.txt which are unique to this toolset. -->

**Compile: pass | Confidence: high**

```yaml
title: BLINDINGCAN App-Bound Key Extraction Tool Execution
id: 7a1b5c4d-9e6f-4d0a-1c8b-4f3e2a5b6c7d
status: experimental
description: >
    Detects execution patterns of the App-Bound encryption key extraction tool
    deployed by BLINDINGCAN, which accepts chrome, edge, or both as arguments
    and writes results to temp files abk_chrome.txt or abk_edge.txt.
references:
    - https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
    - https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html
author: Actioner
date: 2026-12-25
tags:
    - attack.t1555.003
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|endswith:
            - '\abk_chrome.txt'
            - '\abk_edge.txt'
    condition: selection
falsepositives:
    - Security researchers testing App-Bound encryption decryption
level: critical
```

### YARA: BLINDINGCAN New Generation Backdoor, Proxy Loader, Keylogger, App-Bound Tool, and Stager

Five YARA rules detect the backdoor, proxy loaders, keylogger plugin, App-Bound key tool, and stager via campaign-unique encryption keys, markers, filenames, and CLSIDs. Positive test confirmed match on synthetic sample; negative test confirmed no false match.
<!-- audit: compile-status=pass (yarac exits 0); five rules total; APT_Lazarus_BLINDINGCAN_NewGen_Backdoor requires 3-of-7 distinctive strings with MZ header and <10MB; APT_Lazarus_BLINDINGCAN_Proxy_Loader requires loader key + payload filename; APT_Lazarus_BLINDINGCAN_Keylogger_Plugin requires RC4 key + 2 output filenames; APT_Lazarus_BLINDINGCAN_AppBound_Tool requires output filenames or CLSID combinations; APT_Lazarus_BLINDINGCAN_Stager requires 3 NLS filenames or campaign ID with key/service name; positive/negative testing passed. -->

**Compile: pass | Confidence: high**

```yara
import "pe"

rule APT_Lazarus_BLINDINGCAN_NewGen_Backdoor
{
    meta:
        description = "Detects Lazarus Group BLINDINGCAN new generation backdoor via hardcoded encryption keys, campaign markers, and distinctive strings"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "78b8e4f228e7742d5f944de97025cdbd20f1294e50def820715048d552e5c123"
        hash2 = "2405ae61e0ade76b5054ff91f4d609c50476ae4597da371496bca5572fd3b466"
        tlp = "WHITE"
        severity = "critical"

    strings:
        $chacha_session_key = "CeOu21OF24qC1e0MpN2Y51i4t6Y10kfC" ascii
        $chacha_config_key = "xdeh1t0c4SI8h0oYqY3wE7I598Ges8QX" ascii
        $rc4_key = "1OF24qC1" ascii
        $campaign_marker = "g9nr7xi5gh1P0DcY" ascii
        $campaign_id = "29OU2AS1VEelqUxJ" ascii
        $session_fmt = "29OU2AS1VEelqUxJ_%08x" ascii
        $c2_path = "/main.php" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        3 of them
}

rule APT_Lazarus_BLINDINGCAN_Proxy_Loader
{
    meta:
        description = "Detects BLINDINGCAN proxy loader DLLs via the distinctive ChaCha20 decryption key used to unpack the payload"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "b0589ba662ed62472e8f27a72ee2b7ef0ec093a484b389687f14bf314a6227b4"
        tlp = "WHITE"
        severity = "high"

    strings:
        $loader_key = "I will be success in my work.NR" ascii
        $dotnet_dll = "dotnet.dll" ascii fullword
        $eutil_inf = "eutil.inf" ascii fullword

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        $loader_key and
        1 of ($dotnet_dll, $eutil_inf)
}

rule APT_Lazarus_BLINDINGCAN_Keylogger_Plugin
{
    meta:
        description = "Detects BLINDINGCAN keylogger/clipboard capture plugin via output filenames and RC4 key"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "5b2657c7274f5dd9713dc00bda902bfa81b55496c28f800034ee000d102df5f3"
        tlp = "WHITE"
        severity = "high"

    strings:
        $rc4_key = "1OF24qC1" ascii
        $keylog_file = "ThumbCaches.db" ascii wide
        $clip_file = "ClipCaches.db" ascii wide
        $config_path = "IconCaches.ini" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        $rc4_key and
        2 of ($keylog_file, $clip_file, $config_path)
}

rule APT_Lazarus_BLINDINGCAN_AppBound_Tool
{
    meta:
        description = "Detects BLINDINGCAN custom App-Bound encryption key extraction tool targeting Chrome and Edge browsers"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "bc183e2088c4a3874c4048463dc5f6bda91399a6ad958eea3de5ccff49a9541a"
        tlp = "WHITE"
        severity = "high"

    strings:
        $abk_chrome = "abk_chrome.txt" ascii wide
        $abk_edge = "abk_edge.txt" ascii wide
        $appb_prefix = "APPB" ascii
        $chrome_clsid = "708860E0-F641-4611-8895-7D867DD3675B" ascii wide nocase
        $edge_clsid = "1FCBE96C-1697-43AF-9140-2897C7C69767" ascii wide nocase
        $app_bound_key = "app_bound_encrypted_key" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        (
            ($abk_chrome and $abk_edge) or
            (2 of ($chrome_clsid, $edge_clsid, $appb_prefix, $app_bound_key) and 1 of ($abk_chrome, $abk_edge))
        )
}

rule APT_Lazarus_BLINDINGCAN_Stager
{
    meta:
        description = "Detects BLINDINGCAN service-hosted stager via NLS config file naming pattern and campaign identifiers"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "5138d7c4a5cd2e934a098bc89af05c77878a73ccc8caf21e2415a81d15eb70a6"
        tlp = "WHITE"
        severity = "critical"

    strings:
        $nls1 = "C_27098.NLS" ascii wide
        $nls2 = "C_27099.NLS" ascii wide
        $nls3 = "C_27100.NLS" ascii wide
        $nls4 = "C_27101.NLS" ascii wide
        $nls5 = "C_27102.NLS" ascii wide
        $campaign_id = "29OU2AS1VEelqUxJ" ascii
        $chacha_key = "CeOu21OF24qC1e0MpN2Y51i4t6Y10kfC" ascii
        $svc_display = "Microsoft Diagnostics Toolset" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        (3 of ($nls*) or ($campaign_id and 1 of ($chacha_key, $svc_display)))
}
```

### Suricata: BLINDINGCAN C2 Domain Resolution and Campaign Marker

Three Suricata rules detect DNS resolution of the two known C2 domains and HTTP POST traffic containing the campaign-specific fixed marker value. Caveat: the HTTP rule (sid:1000102) requires TLS decryption (SSL/TLS inspection or proxy-based decryption) to inspect HTTPS traffic, since BLINDINGCAN uses HTTPS for C2 communication.
<!-- audit: compile-status=pass (suricata -T -S exits 0, "Configuration provided was successfully loaded"); rule 1000100 dns.query for coolinfo.online; rule 1000101 dns.query for directormanage.site; rule 1000102 http.method POST + http.uri /main.php + http.request_body g9nr7xi5gh1P0DcY; all use dot-notation sticky buffers as required by Suricata. Caveat: C2 domains may rotate; monitor for infrastructure changes. SIDs in local range (1000000-1999999). -->
<!-- revision: moved SIDs from ET reserved range (2100xxx) to local range (1000xxx); added TLS decryption caveat for HTTP rule -->

**Compile: pass | Confidence: high**

```
alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to BLINDINGCAN C2 Domain coolinfo.online"; flow:to_server; dns.query; content:"coolinfo.online"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain; metadata:author Actioner, created_at 2026-12-25; sid:1000100; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to BLINDINGCAN C2 Domain directormanage.site"; flow:to_server; dns.query; content:"directormanage.site"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain; metadata:author Actioner, created_at 2026-12-25; sid:1000101; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - BLINDINGCAN C2 POST to /main.php with Campaign Marker"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/main.php"; fast_pattern; http.request_body; content:"g9nr7xi5gh1P0DcY"; classtype:trojan-activity; reference:url,www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain; metadata:author Actioner, created_at 2026-12-25; sid:1000102; rev:1;)
```

### Snort (2.9): BLINDINGCAN C2 Campaign Marker Detection

Detects HTTP POST to /main.php with the BLINDINGCAN-specific campaign marker in the request body. Caveat: requires HTTP preprocessor enabled. Additionally, since BLINDINGCAN uses HTTPS for C2 communication, this rule requires TLS decryption (SSL inspection or proxy-based decryption) to inspect the plaintext HTTP layer.
<!-- audit: compile-status=pass (snort -T exits 0 with minimal config including http_inspect preprocessor and classification definition); uses tcp protocol with http_method/http_uri/http_client_body Snort 2.9 keywords; tested with Snort 2.9.20. SID in local range (1000000-1999999). -->
<!-- revision: moved SID from ET reserved range (2100200) to local range (1000200); added TLS decryption caveat -->

**Compile: pass | Confidence: high**

```
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - BLINDINGCAN C2 POST to /main.php with Campaign Marker"; flow:established,to_server; content:"POST"; http_method; content:"/main.php"; http_uri; fast_pattern; content:"g9nr7xi5gh1P0DcY"; http_client_body; classtype:trojan-activity; reference:url,www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain; metadata:author Actioner, created 2026-12-25; sid:1000200; rev:1;)
```

## Lessons Learned

This campaign demonstrates several trends in advanced persistent threat evolution:

1. **Cryptographic modernization:** The shift from RSA-2048/AES-128/HC-256 to X25519/ChaCha20 reflects the broader industry move toward modern, high-performance cryptographic primitives. Defenders relying on decryption of captured traffic (even with server keys) face increasing difficulty as forward-secrecy key agreement becomes standard in malware.

2. **Anti-EDR techniques are mainstreaming:** The use of SysWhispers2-style indirect syscalls, previously seen mainly in red-team tooling, is now standard in state-sponsored malware. EDR vendors must move detection points below the userland hook layer.

3. **Rapid adaptation to browser security features:** The custom tool targeting Chrome's App-Bound Encryption (a relatively recent security feature) shows that state-sponsored actors track and counter defensive improvements faster than many organizations deploy them.

4. **NLS file abuse for configuration storage:** Storing encrypted configuration as Windows NLS codepage files in System32 is a creative technique that blends in with the filesystem but creates a highly specific detection opportunity.

5. **Operational continuity despite tool rewrite:** Despite a ground-up rewrite of the cryptographic and transport layers, the command set and operational workflow remain stable, suggesting institutional continuity in the development team and operational playbooks.

## Sources

- [Gen Digital Research Blog](https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain) -- primary technical analysis of the BLINDINGCAN rewrite with IOCs, encryption details, and behavioral analysis
- [The Hacker News](https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html) -- news coverage summarizing the Gen Digital research
- [JPCERT/CC BLINDINGCAN Analysis (2020)](https://blogs.jpcert.or.jp/en/2020/09/BLINDINGCAN.html) -- original BLINDINGCAN technical analysis with legacy IOCs and C2 protocol details
- [CISA MAR-10295134-1.v1 (AR20-232A)](https://www.cisa.gov/news-events/analysis-reports/ar20-232a) -- CISA malware analysis report on original BLINDINGCAN with file hashes and network indicators
- [SentinelOne BLINDINGCAN Analysis](https://www.sentinelone.com/blog/the-blindingcan-rat-and-malicious-north-korean-activity/) -- additional context on BLINDINGCAN RAT and North Korean operations
- [ChromElevator (xaitax/GitHub)](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption) -- public tool for Chrome App-Bound Encryption decryption, used by the actors
- [Tanium - Detecting Malicious Windows Services](https://www.tanium.com/blog/back-basics-detecting-malicious-windows-services-tanium) -- reference for detecting malicious svchost-hosted services
- [Microsoft - Configuring Additional LSA Protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection) -- guidance on enabling RunAsPPL to mitigate LSA security package abuse

---
*Report generated by Actioner*
