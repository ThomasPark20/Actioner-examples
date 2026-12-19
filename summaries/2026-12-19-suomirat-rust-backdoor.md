# Technical Analysis Report: SUOMIRAT Rust-Based Backdoor (2026-12-19)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-19
Version: 1.0

## Executive Summary

SUOMIRAT is a novel Rust-based backdoor with operator-triggered worm capabilities, tracked as REF1732 by Elastic Security Labs. It is delivered through ClickFix social engineering lures served by the KongTuke traffic distribution system (TDS) on compromised WordPress sites. Victims are tricked into pasting a command into the Windows Run dialog, which downloads and executes a multi-stage loader chain. The loader uses a legitimately signed Embarcadero binary (`vclreg.exe`) to sideload a malicious DLL, which decrypts, decompresses, and manually maps the Rust-based SUOMIRAT agent into memory using `NtCreateSection`/`NtMapViewOfSection`, bypassing the standard Windows loader.

SUOMIRAT supports a full operator toolkit including command execution, file operations, screenshots, Beacon Object File (COFF) loading, persistence management, and an SMB-based worm module that propagates via writable network shares. It communicates with C2 infrastructure over HTTPS using WinHTTP with ChaCha20-Poly1305 encrypted protobuf tasking, with ephemeral X25519 key exchange. Elastic's sinkhole of DGA domains showed beacon traffic from 170 unique IPs across 10 countries. A separate Node.js monitoring module targets NodeSnake and InterlockRAT JavaScript implants. As of December 18, 2026, Elastic had not observed the worm module firing in live telemetry. No attribution to a named threat group has been made.

## Background: ClickFix/KongTuke Delivery Ecosystem

KongTuke is a traffic distribution system that serves ClickFix-style social engineering lures from compromised WordPress sites. The compromise occurs through a supply-chain attack that alters JavaScript from a trusted widget provider. The injected code checks whether the visitor is a logged-in WordPress administrator and, if so, installs a malicious WordPress plugin named `wmedia-optimizer`, which copies itself to the must-use plugin directory and injects JavaScript into visitor browsers. This delivery mechanism is not unique to SUOMIRAT; it has been used by multiple threat actors. Elastic tracks the SUOMIRAT-specific activity as cluster REF1732, noting it as an evolution of a DLL artifact first documented by Palo Alto Networks Unit 42 in August 2026.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-08-XX | Palo Alto Networks Unit 42 documents earlier DLL artifact (precursor to SUOMIRAT) |
| 2026-11-27 to 2026-12-03 | DGA domain generation window observed by Elastic (example domains listed in IOCs) |
| 2026-12-01 | Elastic registers sinkhole domains based on DGA output |
| 2026-12-18 | Elastic Security Labs publishes REF1732 / SUOMIRAT analysis |
| 2026-12-18 to 2026-12-19 | The Hacker News and GBHackers report on SUOMIRAT |

## Root Cause: ClickFix Social Engineering via KongTuke TDS

Initial access is achieved through social engineering. Compromised WordPress sites running the KongTuke TDS present ClickFix lures that instruct the victim to paste a command into the Windows Run dialog to "verify" themselves. The pasted command uses one of several download variants (`curl.exe`, `bitsadmin /transfer`, or `cmd /c start ... curl.exe -K-`) to fetch a bootstrap batch script from a `/ue/c/<id>` endpoint on delivery infrastructure. The victim's trust in the legitimate-looking website, combined with the simplicity of the paste-and-run action, bypasses traditional phishing detection.

## Technical Analysis of the Malicious Payload

### 1. KongTuke Delivery and Bootstrap

The KongTuke JavaScript loader on compromised WordPress sites queries the controller at `glegchner[.]com/ads.php`, which returns a Base64-encoded URL for the current loader. The loader calls `verify` and `status` endpoints and places a clipboard command for the victim to paste. Compromised sites proxy KongTuke JavaScript through `/asset-cache/fjs`. When the victim pastes the command into Run, it fetches a bootstrap batch script from `/ue/c/<id>` on delivery hosts such as `syncservice9638[.]com` or `linktrust1611[.]com`.

The bootstrap script creates the working directory at `%APPDATA%\Microsoft\Windows\Themes\`, downloads `vclreg.exe` (a legitimately signed, renamed Embarcadero binary) and `vclx370.bpl` (the SUOMIRAT module) using `curl.exe --ssl-no-revoke`, and removes the Zone.Identifier ADS (Mark-of-the-Web bypass). It writes a plaintext config sidecar file `t` containing the campaign token and C2 host, then executes: `start "" /min vclreg.exe -q vclx370.bpl`.

### 2. Loader Execution and In-Memory Unpacking

The signed `vclreg.exe` loads the DLL through `LoadLibraryW`/`GetProcAddress` and calls `DllRegisterServer`. The loader operates in three modes controlled by environment variables:
- `SUOMI_AGENT=1`: Unpacks and starts the agent in the current process
- `SUOMI_BROWSER=1`: Launches a suspended headless browser (`msedge.exe` observed), patches its entry point with a 14-byte jump, and maps the SUOMIRAT module into the browser's private memory
- Neither set: The process becomes a child-process watchdog
- `SUOMI_WORKER=1`: Makes child processes run a small task loop instead of a full agent

The in-memory unpacking uses Speck128/128 CTR decryption (key: `bea2310036b9258dde41df42300ee4ba`, counter: `3a96d529ea67bc69bc71fbfb5059e5c4`) on approximately 625 KB of ciphertext reconstructed from 303 constant-building routines using per-chunk LCG and XOR. The decrypted payload is decompressed with a custom LZSS variant and manually mapped via `NtCreateSection`/`NtMapViewOfSection`, with execution transferred to the agent's `Start` export.

### 3. C2 Infrastructure

SUOMIRAT communicates over HTTPS via WinHTTP, supporting system proxy, PAC, and SOCKS4/5. C2 host configuration is resolved in order: `SUOMI_H` environment variable, then the `t` sidecar file, then DGA fallback.

**C2 Protocol:**
- Handshake: Ephemeral X25519 key exchange with an embedded server public key
- Key derivation: HKDF-SHA256 derives four directional keys
- Encryption: ChaCha20-Poly1305 AEAD wrapping protobuf-serialized tasking
- Jitter: Server-controlled reconnect intervals

**C2 API Endpoints:**
- `/agent/v2/handshake` -- Initial key exchange
- `/agent/v2/beacon` -- Polling for tasks
- `/agent/v2/task-ack` -- Task acknowledgment
- `/agent/v2/result` -- Small result upload
- `/agent/v2/result-chunk/start`, `/agent/v2/result-chunk/append`, `/agent/v2/result-chunk/finish` -- Chunked result upload

**DGA Mechanism:** Uses `GetSystemTimePreciseAsFileTime` divided by 172,800 seconds (2-day windows). Generates two domains per window for previous, current, and next windows (six total). Domains use a word list of 25 prefix words (azure, cloud, sync, win, micro, sys, tele, host, cdn, api, edge, core, net, web, app, data, link, node, base, stat, ops, global, auth, login, portal) and 25 suffix words (update, service, metrics, drive, store, mail, box, run, task, job, guard, cast, stream, flow, byte, bit, hex, hash, crypt, key, pass, token, cert, sign, trust) plus a four-digit number and `.com` or `.net` TLD.

**Known C2 Domains:** `cdnbox7258[.]com`, `syncjob4080[.]com`, `webupdate6281[.]net`, `authmail8781[.]net`

**Delivery Hosts:** `syncservice9638[.]com`, `linktrust1611[.]com`

### 4. Platform-Specific Behavior

#### Windows

SUOMIRAT is Windows-only. All observed behavior targets Windows systems.

**Task Types:**
- `cmd`/`shell` and `powershell`: Command execution
- `exec`: Process creation via `CreateProcessW`
- `file`: File operations
- `screenshot`: Screen capture
- `bof`: COFF loader (Beacon Object Files)
- `worm`: Network propagation module
- `sleep`: Ekko/Foliage-like timer-queue-based sleep obfuscation
- `persist_scan`, `persist`, `persist_remove`: Persistence framework management

**Worm Module (operator-triggered, not automatic):**
1. **Recon:** `GetAdaptersInfo`, `GetIpNetTable` (ARP cache), TCP 445 probes on up to 13 hosts concurrently
2. **Share/AD Enumeration:** `NetShareEnum` (skipping IPC$, ADMIN$, PRINT$, FAX$, SMS*$), `C$` user enumeration, domain trust discovery via `DsEnumerateDomainTrustsW`, computer object enumeration via `NetQueryDisplayInformation`, Domain Computers group, or LDAP
3. **Binary Acquisition:** Uses cached `vclimg370-host.exe` or downloads via `curl.exe` from DGA domain
4. **Staging:** Write-tests `.vclimg370.tmp`, copies `vclreg.exe` and `vclx370.dat` to target users' `AppData\Roaming\Microsoft\Windows\Themes\`, writes `ThemeCache.cmd` to Startup folders, injects launch blocks between `vclimg370` and `vclimg370-end` markers into `.bat`, `.cmd`, `.ps1`, `.vbs`, `.vbe`, `.js`, `.jse` files under approximately 1 MB

**Node.js Monitoring Module:**
Polls for `node.exe` processes, checks established connections against a watchlist of IPs (or activates on hostname `AUS1-WHSE-012`). Scans `%LOCALAPPDATA%\node`, `%LOCALAPPDATA%\Temp`, `%PUBLIC%`, `%TEMP%` for `.js`, `.cjs`, `.mjs`, `.odf` files. Hooks scripts containing markers (`a0_0x`, `websocket`, `encryptdata`, `fromdata`, `socks5`) and logs activity to `%LOCALAPPDATA%\Microsoft\Windows\Explorer\b0\thumbcache_idx.db` as JSONL, then compressed and encrypted for C2 exfiltration. Elastic assesses with high confidence this targets NodeSnake and InterlockRAT-related JavaScript implants.

**Persistence Framework:** Covers registry Run/RunOnce/RunOnceEx keys (HKCU and HKLM, including Wow6432Node and Policies\Explorer\Run variants), Winlogon Shell/Userinit, Windows Load/Run, UserInitMprLogonScript, Command Processor AutoRun, screensaver SCRNSAVE.EXE, Active Setup, Group Policy scripts, Terminal Server Run keys, scheduled tasks (`%WINDIR%\System32\Tasks`), Office startup folders, Startup folder, and NETLOGON/SYSVOL script directories. Fallback: `ThemeCache` value in `HKCU\...\Run`.

### 5. Anti-Forensics / Evasion Techniques

- **Mark-of-the-Web bypass:** Bootstrap script removes Zone.Identifier ADS from downloaded files
- **Signed binary proxy execution:** Uses legitimately signed Embarcadero `vclreg.exe` as the host process
- **Manual PE mapping:** `NtCreateSection`/`NtMapViewOfSection` bypasses the Windows loader and many DLL-load monitoring tools
- **In-memory decryption:** Speck128/128 CTR decryption of embedded payload avoids static file scanning
- **Constant obfuscation:** Payload reconstructed from 303 constant-building routines using per-chunk LCG and XOR
- **Browser process injection:** Alternate path uses a headless browser (`msedge.exe`) with entry point patching
- **VM detection:** Checks SMBIOS product string against: amazon ec2, bochs, google, compute, hyper-v, innotek, kvm, parallels, qemu, vbox, virtualbox, vmware, xen
- **Sleep obfuscation:** Ekko/Foliage-like timer-queue-based technique
- **Marker file:** `C:\somedaysomeyear.VON` changes the SMBIOS product field to evade VM detection
- **Parent process spoofing:** Child processes spoof their parent process

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1[.]2[.]3[.]4`)

### File System

| Platform | Path / Filename | Hash (SHA256) | Description |
|----------|-----------------|---------------|-------------|
| Windows | vclimg370.bpl | 2e6d1fbb7b63f4f284931d61a4fe8d7ca796812d14350289e5cab82e9862b48f | SUOMIRAT module |
| Windows | vclimg370.bpl | 8232e7c54717dd64532a0942a2e16d59c9713ba73ad4028922b039527515d0b1 | SUOMIRAT module |
| Windows | vclimg370.bpl | 182464195b349309998c3eb07ae16e5fcaa12867f16089c6d946880c9a3ea87c | SUOMIRAT module |
| Windows | vclimg370.bpl | ed3c5de5a9a9a3082b3e66d3138e866d26435b3a9eb518ebc05d4242ea77cfa0 | SUOMIRAT module |
| Windows | Batch files (delivery) | cc35a8c69dec2140c8df50c95ba3b0faa2b83e794846c067265f619966086372 | Bootstrap batch |
| Windows | Batch files (delivery) | 84b732858159de26ba44b079870cdea0e90583c0165e85a840108ec8039ed775 | Bootstrap batch |
| Windows | Batch files (delivery) | 101415ccdb892b1d2b567fc719afc063f7844ca517a919a2452989b74f138b1e | Bootstrap batch |
| Windows | Batch files (delivery) | 0a24f3799389010ffe3dccbca13fa9d4a91c429d1e7db5f25a9293263d546dc5 | Bootstrap batch |
| Windows | Batch files (delivery) | aa0507d4629f1d74a13bc9b78d486322b9ede87c48d925bff6c4044589e8d43a | Bootstrap batch |
| Windows | Batch files (delivery) | 0fa6f0913269fa1390ec1ee288d023b336c2d87ba0b1c06cc5806ae39931ed81 | Bootstrap batch |
| Windows | KongTuke JS loader | 8b2658a47e119be434d91ef43784de82426265541f871adf2d28f03a1f3418ce | JavaScript loader |
| Windows | %APPDATA%\Microsoft\Windows\Themes\ | -- | Main working directory |
| Windows | %APPDATA%\Microsoft\Windows\Themes\vclreg.exe | -- | Renamed signed Embarcadero host binary |
| Windows | %APPDATA%\Microsoft\Windows\Themes\vclx370.bpl | -- | SUOMIRAT loader module |
| Windows | %APPDATA%\Microsoft\Windows\Themes\vclx370.dat | -- | SUOMIRAT loader module (alternate name) |
| Windows | %APPDATA%\Microsoft\Windows\Themes\t | -- | Plaintext config (campaign token + C2 host) |
| Windows | %APPDATA%\Microsoft\Windows\Themes\v.txt | -- | Diagnostic log |
| Windows | %APPDATA%\Microsoft\Windows\Themes\success.txt | -- | Handshake validation marker |
| Windows | %APPDATA%\Microsoft\Windows\Themes\ThemeCache.cmd | -- | Startup-folder persistence launcher |
| Windows | %APPDATA%\Microsoft\Windows\Themes\.vclimg370.tmp | -- | Write-probe file (worm module) |
| Windows | %APPDATA%\Microsoft\Windows\Themes\vclimg370-host.exe | -- | Cached host binary for worm propagation |
| Windows | %LOCALAPPDATA%\Microsoft\Windows\Explorer\b0\thumbcache_idx.db | -- | Node.js monitoring JSONL log |
| Windows | C:\somedaysomeyear.VON | -- | SMBIOS product field marker file |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | cdnbox7258[.]com | SUOMIRAT C2 |
| Domain | syncjob4080[.]com | SUOMIRAT C2 |
| Domain | webupdate6281[.]net | SUOMIRAT C2 |
| Domain | authmail8781[.]net | SUOMIRAT C2 |
| Domain | syncservice9638[.]com | Delivery / payload host |
| Domain | linktrust1611[.]com | Delivery / payload host |
| Domain | glegchner[.]com | KongTuke controller (/ads.php) |
| Domain | cdnhash8202[.]com | DGA example (Nov 27 - Dec 3 window) |
| Domain | globalupdate7834[.]net | DGA example (Nov 27 - Dec 3 window) |
| Domain | microrun2689[.]net | DGA example (Nov 27 - Dec 3 window) |
| Domain | linkbyte9229[.]net | DGA example (not confirmed C2) |
| Domain | stattoken7426[.]com | Elastic sinkhole (not attacker infrastructure) |
| Domain | corecrypt2705[.]net | Elastic sinkhole (not attacker infrastructure) |
| Domain | basebyte4241[.]com | Elastic sinkhole (not attacker infrastructure) |
| IP | 62[.]3[.]53[.]87 | Node.js monitoring watchlist / JS-B59 fallback C2 |
| IP | 146[.]70[.]139[.]165 | Node.js monitoring watchlist / JS-B59 fallback C2 |
| IP | 86[.]106[.]87[.]134 | Node.js monitoring watchlist / JS-B59 fallback C2 |
| IP | 91[.]190[.]100[.]45 | Node.js monitoring watchlist |
| IP | 89[.]106[.]83[.]100 | Node.js monitoring watchlist |
| IP | 82[.]102[.]16[.]46 | Node.js monitoring watchlist |
| URL Pattern | /ue/c/\<id\> | Bootstrap script delivery endpoint |
| URL Pattern | /ue/x/\<id\> | Host executable delivery endpoint |
| URL Pattern | /ue/b/\<id\> | SUOMIRAT payload delivery endpoint |
| URL Pattern | /asset-cache/fjs | Compromised site KongTuke JS proxy path |
| URL Pattern | /agent/v2/handshake | C2 handshake endpoint |
| URL Pattern | /agent/v2/beacon | C2 beacon/tasking endpoint |
| URL Pattern | /agent/v2/task-ack | C2 task acknowledgment endpoint |
| URL Pattern | /agent/v2/result | C2 result upload endpoint |
| URL Pattern | /agent/v2/result-chunk/{start,append,finish} | C2 chunked result upload |

### Behavioral

**Mutex:** `Global\<hash>` where the hash is a modified FNV-1a 64-bit of `suomi_com_guard_` plus the UTF-16LE computer name. Lab example: `Global\eca492c96f13c401` (host `DESKTOP-QV4TDIE`).

**Environment Variables:** `SUOMI_H` (C2 host), `SUOMI_K` (campaign token), `SUOMI_AGENT`, `SUOMI_BROWSER`, `SUOMI_WORKER`.

**Registry Persistence (fallback):** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `ThemeCache` pointing to `ThemeCache.cmd` in the Themes directory.

**Account Enumeration:** Reads `HKCU\Software\Microsoft\IdentityCRL\StoredIdentities` for email addresses.

**Script Injection Markers:** Injects code blocks between `vclimg370` and `vclimg370-end` markers in `.bat`, `.cmd`, `.ps1`, `.vbs`, `.vbe`, `.js`, `.jse` files during worm propagation.

**Node.js Script Markers:** `a0_0x`, `websocket`, `encryptdata`, `fromdata`, `socks5`.

**Build Artifact Path:** `C:\Users\n\Desktop\work\suomimania\eu\implant\target\phantom\build\transport-8dd81f4f5a06aa3c\out/c2.protocol.v2.rs`

**Cryptographic Constants:** Speck128/128 CTR key `bea2310036b9258dde41df42300ee4ba`, counter `3a96d529ea67bc69bc71fbfb5059e5c4`.

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
<!-- revision: T1204.004 does not exist in ATT&CK; mapped to T1204.002 (User Execution: Malicious File) which covers the resulting file execution -->
| T1204.002 | User Execution: Malicious File | ClickFix lure instructs victim to paste command into Run dialog, triggering download and execution |
| T1584.004 | Compromise Infrastructure: Server | Compromised WordPress sites serve KongTuke lures |
| T1059 | Command and Scripting Interpreter | Bootstrap batch scripts, PowerShell launchers |
| T1197 | BITS Jobs | `bitsadmin /transfer` variant for payload download |
| T1105 | Ingress Tool Transfer | `curl.exe` downloads of vclreg.exe and vclx370.bpl |
| T1218 | System Binary Proxy Execution | Signed Embarcadero vclreg.exe used as loader host |
| T1140 | Deobfuscate/Decode Files or Information | Speck128 CTR decryption and LZSS decompression of embedded agent |
| T1055 | Process Injection | `NtCreateSection`/`NtMapViewOfSection` manual mapping into process or headless browser |
| T1027.002 | Obfuscated Files or Information: Software Packing | 303 constant-building routines with LCG/XOR for payload reconstruction |
| T1620 | Reflective Code Loading | Manual PE mapping bypassing Windows loader |
| T1553.005 | Subvert Trust Controls: Mark-of-the-Web Bypass | Zone.Identifier ADS removal |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS C2 over WinHTTP with protobuf tasking |
| T1573.001 | Encrypted Channel: Symmetric Cryptography | ChaCha20-Poly1305 AEAD encryption of C2 traffic |
| T1568.002 | Dynamic Resolution: Domain Generation Algorithms | Time-based DGA generating 6 domains per 2-day window |
| T1082 | System Information Discovery | SMBIOS, process enumeration, network configuration |
| T1016 | System Network Configuration Discovery | `GetIpAddrTable`, `GetIpForwardTable`, `GetAdaptersInfo` |
| T1057 | Process Discovery | `CreateToolhelp32Snapshot` for process enumeration |
| T1046 | Network Service Discovery | TCP 445 probing for SMB shares (worm recon) |
| T1135 | Network Share Discovery | `NetShareEnum` for writable share identification |
| T1482 | Domain Trust Discovery | `DsEnumerateDomainTrustsW`, LDAP queries for computer objects |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | ThemeCache Run value, extensive registry persistence framework |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Worm propagation via writable SMB shares |
| T1570 | Lateral Tool Transfer | Copies vclreg.exe and vclx370.dat to remote Themes directories |
| T1113 | Screen Capture | Screenshot task type |
| T1119 | Automated Collection | Node.js monitoring module automated collection to JSONL |
| T1074.001 | Data Staged: Local Data Staging | thumbcache_idx.db JSONL log staging |
| T1005 | Data from Local System | Email harvesting from StoredIdentities registry |
| T1041 | Exfiltration Over C2 Channel | Collected data exfiltrated over the HTTPS C2 channel |
| T1036 | Masquerading | vclreg.exe placed in legitimate Themes directory; ThemeCache.cmd mimics theme caching |

## Impact Assessment

SUOMIRAT represents a sophisticated, full-featured RAT with worm capabilities targeting Windows environments. Elastic's sinkhole telemetry showed beacon traffic from 170 unique IPs across 10 countries (Canada, China, Colombia, France, Germany, Indonesia, Sweden, Switzerland, the United Kingdom, and the United States), indicating a geographically distributed victim base. The worm module has not been observed firing in live telemetry as of December 18, 2026, but its capability to propagate via SMB shares and inject into scripts creates significant lateral movement risk within enterprise environments. The Node.js monitoring component suggests the operators have specific interest in environments running NodeSnake or InterlockRAT implants, potentially indicating overlap or targeting of previously compromised networks.

## Detection & Remediation

### Immediate Detection

Search for the following indicators:

1. **File artifacts:** Look for `vclreg.exe`, `vclx370.bpl`, `vclx370.dat`, `vclimg370.bpl`, `ThemeCache.cmd`, or the config file `t` under `%APPDATA%\Microsoft\Windows\Themes\`
2. **Registry:** Check for `ThemeCache` value in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
3. **Process execution:** Look for `vclreg.exe` with `-q` command-line argument referencing `.bpl` or `.dat` files
<!-- revision: defanged domains in Immediate Detection list -->
4. **Network:** Monitor for DNS queries to the known C2 domains: `cdnbox7258[.]com`, `syncjob4080[.]com`, `webupdate6281[.]net`, `authmail8781[.]net`
5. **Environment variables:** Check for processes with `SUOMI_H`, `SUOMI_K`, `SUOMI_AGENT`, `SUOMI_BROWSER`, or `SUOMI_WORKER` set
6. **File modifications:** Look for `v.txt` or `success.txt` in the Themes directory
7. **Mutex:** Look for mutexes matching pattern `Global\<16-hex-char>` with the `suomi_com_guard_` prefix in the FNV-1a algorithm

### Remediation

1. **Containment:** Isolate affected hosts from the network immediately to prevent worm propagation via SMB
2. **Process termination:** Kill `vclreg.exe` and any associated headless browser processes
3. **File removal:** Delete all artifacts from `%APPDATA%\Microsoft\Windows\Themes\` (vclreg.exe, vclx370.*, vclimg370.*, ThemeCache.cmd, t, v.txt, success.txt)
4. **Registry cleanup:** Remove `ThemeCache` from all Run/RunOnce keys; audit all persistence locations listed in the persistence framework
5. **Script audit:** Search all `.bat`, `.cmd`, `.ps1`, `.vbs`, `.vbe`, `.js`, `.jse` files on affected hosts and network shares for injected blocks between `vclimg370` and `vclimg370-end` markers
6. **Network share audit:** Check writable shares for staged vclreg.exe and vclx370.dat files in users' Themes directories
7. **Credential rotation:** Rotate credentials for accounts on affected hosts, especially any accounts whose emails were enumerable via StoredIdentities
8. **WordPress audit:** If running WordPress, check for the `wmedia-optimizer` plugin and review must-use plugins directory

### Long-Term Hardening

1. **ClickFix awareness training:** Educate users about paste-and-run social engineering attacks
2. **Application whitelisting:** Block execution of unsigned or unexpected binaries in `%APPDATA%` paths
3. **SMB hardening:** Restrict writable share access; monitor for lateral file staging in users' AppData directories
4. **DGA monitoring:** Deploy the full 365-day DGA domain list (available from Elastic's GitHub repository) in DNS monitoring/blocking infrastructure
5. **PowerShell/script monitoring:** Monitor for headless browser launches and script injection patterns
6. **WordPress security:** Regular plugin audits, WAF rules against ClickFix injection patterns

## Detection Rules

<!-- revision: softened conversion claim; tightened summary to two sentences -->
These detections target SUOMIRAT-specific artifacts from the REF1732 campaign at PoC/advisory-specific altitude. All Sigma rules pass pySigma syntax conversion; field mapping depends on the target backend's pipeline -- verify each rule against your pipeline telemetry before production deployment.

### Sigma: SUOMIRAT Loader Execution via Embarcadero Binary
Detects execution of the renamed Embarcadero host binary (`vclreg.exe`) with the `-q` flag loading a SUOMIRAT module (`vclx370` or `vclimg370`), consistent with REF1732 campaign delivery.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert --without-pipeline splunk exit 0; log_scale exit 0. Fields: Image endswith, CommandLine contains -- standard Sysmon/process_creation fields. Values are real (not defanged). FP risk: low -- vclreg.exe with -q and SUOMIRAT module names is highly campaign-specific. Evasion: renaming vclreg.exe defeats this rule (behavioral coverage would need TTP-altitude). -->
<!-- revision: removed .bpl and .dat from selection_module to avoid FP from legitimate Delphi devs; kept vclx370 and vclimg370 which are campaign-specific -->
```yaml
title: SUOMIRAT Loader Execution via Embarcadero Binary
id: 7b3c8d2e-4f1a-5e6b-9c0d-a2b3e4f5d6c7
status: experimental
description: >
    Detects execution of the renamed Embarcadero host binary (vclreg.exe) with the -q flag
    loading a SUOMIRAT module (vclx370 or vclimg370), consistent with REF1732 campaign delivery.
references:
    - https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke
author: Actioner
date: 2026/12/19
tags:
    - attack.t1218
    - attack.t1055
logsource:
    category: process_creation
    product: windows
detection:
    selection_binary:
        Image|endswith: '\vclreg.exe'
    selection_args:
        CommandLine|contains: '-q'
    selection_module:
        CommandLine|contains:
            - 'vclx370'
            - 'vclimg370'
    condition: selection_binary and selection_args and selection_module
falsepositives:
    - Legitimate Embarcadero Delphi development tools using vclreg.exe
level: high
```

### Sigma: SUOMIRAT Persistence via ThemeCache Registry Run Key
Detects creation of the `ThemeCache` registry Run value pointing to a `.cmd` file in the Windows Themes directory, used by SUOMIRAT for persistence.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert --without-pipeline splunk exit 0; log_scale exit 0. Fields: TargetObject, Details -- standard registry_set fields. ThemeCache is not a known legitimate Run value. FP risk: very low. -->
```yaml
title: SUOMIRAT Persistence via ThemeCache Registry Run Key
id: 9a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d
status: experimental
description: >
    Detects creation of the ThemeCache registry Run value pointing to a .cmd file
    in the Windows Themes directory, used by SUOMIRAT for persistence (REF1732).
references:
    - https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke
author: Actioner
date: 2026/12/19
tags:
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection_key:
        TargetObject|contains: '\Software\Microsoft\Windows\CurrentVersion\Run'
    selection_value:
        TargetObject|endswith: '\ThemeCache'
    selection_data:
        Details|contains:
            - '\Microsoft\Windows\Themes\'
            - 'ThemeCache.cmd'
    condition: selection_key and selection_value and selection_data
falsepositives:
    - Unlikely; ThemeCache is not a standard Windows Run value
level: high
```

### Sigma: SUOMIRAT Artifact File Creation in Themes Directory
Detects creation of SUOMIRAT-associated files (`vclreg.exe`, `vclx370.bpl`, `vclx370.dat`, `vclimg370.bpl`, `ThemeCache.cmd`) in the Windows Themes directory (REF1732).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert --without-pipeline splunk exit 0; log_scale exit 0. Fields: TargetFilename -- standard file_event field. Filenames are campaign-specific. FP risk: very low -- these exact filenames in Themes directory are unique to SUOMIRAT. -->
```yaml
title: SUOMIRAT Artifact File Creation in Themes Directory
id: 2d3e4f5a-6b7c-8d9e-0f1a-2b3c4d5e6f7a
status: experimental
description: >
<!-- revision: removed "or the config sidecar t" from description to match actual detection logic (rule does not detect file "t") -->
    Detects creation of SUOMIRAT-associated files (vclreg.exe, vclx370.bpl, vclx370.dat,
    vclimg370.bpl, ThemeCache.cmd) in the Windows Themes directory (REF1732).
references:
    - https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke
author: Actioner
date: 2026/12/19
tags:
    - attack.t1105
    - attack.t1036
logsource:
    category: file_event
    product: windows
detection:
    selection_path:
        TargetFilename|contains: '\Microsoft\Windows\Themes\'
    selection_files:
        TargetFilename|endswith:
            - '\vclreg.exe'
            - '\vclx370.bpl'
            - '\vclx370.dat'
            - '\vclimg370.bpl'
            - '\ThemeCache.cmd'
    condition: selection_path and selection_files
falsepositives:
    - Unlikely; these filenames in the Themes directory are specific to SUOMIRAT
level: high
```

### Snort: SUOMIRAT C2 Beacon URI Pattern
Detects outbound HTTP requests to SUOMIRAT's distinctive `/agent/v2/handshake` and `/agent/v2/beacon` C2 endpoints. SUOMIRAT uses HTTPS; these rules require TLS inspection/decryption to see the URI in plaintext.
**Status:** compile ⚠️ uncompiled (structural check only) · confidence: medium
<!-- audit: Snort not available in this environment. Structural check: http service, flow established to_server, http_uri sticky buffer, content with fast_pattern, all required fields present (msg, sid, rev, classtype). URI paths are campaign-specific C2 protocol endpoints. -->
<!-- revision: downgraded confidence high->medium; added TLS inspection caveat (SUOMIRAT C2 is HTTPS, URI invisible without decryption) -->
```snort
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - SUOMIRAT C2 Beacon Handshake URI"; flow:established, to_server; http_uri; content:"/agent/v2/handshake", fast_pattern; classtype:trojan-activity; reference:url,www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke; metadata:author Actioner, created 2026-12-19; sid:2100001; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - SUOMIRAT C2 Beacon Tasking URI"; flow:established, to_server; http_uri; content:"/agent/v2/beacon", fast_pattern; classtype:trojan-activity; reference:url,www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke; metadata:author Actioner, created 2026-12-19; sid:2100002; rev:1;)
```

### Suricata: SUOMIRAT C2 Beacon URI Pattern
Detects outbound HTTP requests to SUOMIRAT's distinctive `/agent/v2/handshake` and `/agent/v2/beacon` C2 endpoints using Suricata dot-notation buffers. SUOMIRAT uses HTTPS; these rules require TLS inspection/decryption to see the URI in plaintext.
**Status:** compile ⚠️ uncompiled (structural check only) · confidence: medium
<!-- audit: Suricata not available in this environment. Structural check: http protocol, flow established to_server, http.uri dot-notation sticky buffer, content with fast_pattern, all required fields present (msg with Actioner prefix, sid in 2200000+, rev, classtype, metadata). URI paths are campaign-specific. -->
<!-- revision: downgraded confidence high->medium; added TLS inspection caveat (SUOMIRAT C2 is HTTPS, URI invisible without decryption) -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - SUOMIRAT C2 Beacon Handshake URI Pattern"; flow:established,to_server; http.uri; content:"/agent/v2/handshake"; fast_pattern; classtype:trojan-activity; reference:url,www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke; metadata:author Actioner, created_at 2026-12-19; sid:2200001; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - SUOMIRAT C2 Beacon Tasking URI Pattern"; flow:established,to_server; http.uri; content:"/agent/v2/beacon"; fast_pattern; classtype:trojan-activity; reference:url,www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke; metadata:author Actioner, created_at 2026-12-19; sid:2200002; rev:1;)
```

### Suricata: SUOMIRAT Known C2 Domain DNS Queries
Detects DNS queries to known SUOMIRAT C2 domains published in the REF1732 report.
**Status:** compile ⚠️ uncompiled (structural check only) · confidence: high
<!-- audit: Suricata not available. Structural check: dns protocol, flow to_server, dns.query sticky buffer, content with nocase and fast_pattern. Domains are confirmed C2 from Elastic's IOC table. Each domain gets its own rule/SID for granular alerting. -->
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - SUOMIRAT Known C2 Domain cdnbox7258.com"; flow:to_server; dns.query; content:"cdnbox7258.com"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke; metadata:author Actioner, created_at 2026-12-19; sid:2200003; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - SUOMIRAT Known C2 Domain syncjob4080.com"; flow:to_server; dns.query; content:"syncjob4080.com"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke; metadata:author Actioner, created_at 2026-12-19; sid:2200004; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - SUOMIRAT Known C2 Domain webupdate6281.net"; flow:to_server; dns.query; content:"webupdate6281.net"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke; metadata:author Actioner, created_at 2026-12-19; sid:2200005; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - SUOMIRAT Known C2 Domain authmail8781.net"; flow:to_server; dns.query; content:"authmail8781.net"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke; metadata:author Actioner, created_at 2026-12-19; sid:2200006; rev:1;)
```

### YARA: SUOMIRAT Rust Backdoor
Detects the SUOMIRAT Rust-based backdoor via build path strings, environment variable names, mutex prefix, C2 URI paths, Speck128 crypto constants, and script injection markers from published samples.
**Status:** compile ✅ compiles · confidence: high · sample: fired ✓
<!-- audit: yarac exit 0. yara fired on positive sample containing published strings (build path "suomimania", env vars, mutex prefix, C2 paths, injection markers) with MZ header; quiet on negative. Positive constructed from source-published strings, not invented. Condition: PE header + filesize < 5MB + any of multiple distinctive string/byte families. Any single family match (build paths, mutex, 2+ env vars, 2+ C2 paths, Speck key/ctr, marker file, injection markers) is sufficient. FP risk: very low -- strings are unique to SUOMIRAT. -->
```yara
rule Malware_SUOMIRAT_Rust_Backdoor
{
    meta:
        description = "Detects SUOMIRAT Rust-based backdoor via build path strings, environment variable names, mutex prefix, and crypto constants (REF1732)"
        author = "Actioner"
        date = "2026-12-19"
        reference = "https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke"
        hash = "2e6d1fbb7b63f4f284931d61a4fe8d7ca796812d14350289e5cab82e9862b48f"
        hash = "8232e7c54717dd64532a0942a2e16d59c9713ba73ad4028922b039527515d0b1"
        severity = "critical"

    strings:
        $build_path = "suomimania" ascii
        $build_path2 = "c2.protocol.v2.rs" ascii
        $mutex_prefix = "suomi_com_guard_" ascii wide
        $env1 = "SUOMI_H" ascii wide
        $env2 = "SUOMI_K" ascii wide
        $env3 = "SUOMI_AGENT" ascii wide
        $env4 = "SUOMI_BROWSER" ascii wide
        $env5 = "SUOMI_WORKER" ascii wide
        $c2_path1 = "/agent/v2/handshake" ascii
        $c2_path2 = "/agent/v2/beacon" ascii
        $c2_path3 = "/agent/v2/task-ack" ascii
        $c2_path4 = "/agent/v2/result" ascii
        $speck_key = { be a2 31 00 36 b9 25 8d de 41 df 42 30 0e e4 ba }
        $speck_ctr = { 3a 96 d5 29 ea 67 bc 69 bc 71 fb fb 50 59 e5 c4 }
        $marker_file = "somedaysomeyear.VON" ascii wide
        $inject_start = "vclimg370" ascii wide
        $inject_end = "vclimg370-end" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        (
            any of ($build_path*) or
            $mutex_prefix or
            (2 of ($env*)) or
            (2 of ($c2_path*)) or
            any of ($speck*) or
            ($marker_file) or
            ($inject_start and $inject_end)
        )
}
```

## Lessons Learned

1. **ClickFix social engineering remains effective:** The paste-and-run technique bypasses traditional email-based phishing detection and relies on user trust in compromised legitimate websites. Organizations need specific awareness training for this attack vector.
2. **Signed binary proxy execution continues to be a viable evasion technique:** The use of a legitimately signed Embarcadero binary as the host process underscores the need for application whitelisting beyond simple code-signing checks.
3. **Worm capabilities add urgency to detection:** Even though the worm module was not observed firing in the wild, its capability to propagate via SMB shares and inject into script files means that a single compromise can quickly escalate to a network-wide incident if not detected early.
4. **DGA-based C2 fallback complicates blocking:** The well-structured DGA with predictable 2-day windows allows preemptive domain registration (as Elastic demonstrated with their sinkhole), but also means blocking requires maintaining a rolling domain list.
5. **Cross-threat monitoring is unusual:** SUOMIRAT's Node.js module targeting NodeSnake and InterlockRAT implants suggests operators are monitoring for competing or allied threat actor activity within compromised environments, a capability rarely documented in public reporting.

## Sources

- [Elastic Security Labs - SUOMIRAT: Meet the Rust backdoor distributed via KongTuke with worm capabilities](https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke) -- Primary technical analysis (REF1732); source of all IOCs, TTPs, DGA algorithm, and detection content
- [The Hacker News - New Rust-Based SUOMIRAT Backdoor With Worming Capabilities Deployed via ClickFix Attacks](https://thehackernews.com/2026/12/new-rust-based-suomirat-backdoor-with.html) -- Secondary reporting; additional context on KongTuke delivery and WordPress plugin compromise
- [GBHackers - New SUOMIRAT Rust-Based Backdoor Uses ClickFix Attacks to Infiltrate Windows Networks](https://gbhackers.com/new-suomirat-rust-based-backdoor/) -- Secondary reporting (content not retrieved; listed for completeness)
- [Elastic Labs Releases - DGA Domain List](https://github.com/elastic/labs-releases/blob/main/indicators/suomirat/dga_domains.csv) -- Full 365-day DGA domain candidate list for proactive blocking

---
*Report generated by Actioner*
