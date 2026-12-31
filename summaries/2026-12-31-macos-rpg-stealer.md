# Technical Analysis Report: macOS RPG Stealer (2026-12-31)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-31
Version: FINAL

## Executive Summary

RPG Stealer is a newly discovered macOS infostealer and remote access tool (RAT) identified by Jamf Threat Labs researcher Thijs Xhaflaire. The malware uses a ClickFix-style social engineering lure to trick users into pasting a `curl` command into Terminal, which downloads a signed loader from a C2 server at 196.251.107[.]17:8443. The loader, signed with a valid (now-revoked) Apple Developer ID belonging to DRASA STUDIO LTD, decrypts an AES-256-encrypted payload embedded in a custom `__appzip` Mach-O section and drops two applications: Chrome.Updater.app (the main agent) and System Services.app (a watchdog). The agent then uses fake GUI prompts to social-engineer Full Disk Access and the user's login password, enabling comprehensive data theft from browsers, keychains, crypto wallets, password managers, messaging apps, and developer credentials (including AI tool tokens). A Hidden VNC (HVNC) capability allows real-time browser session hijacking via the DevTools protocol. All C2 communication is certificate-pinned HTTPS. Attribution is unknown; the operator panel is branded "RPG Stealler" (sic) with a Russian-language interface.

The scope of data theft is exceptionally broad, targeting not only traditional credential stores but also cloud provider tokens (AWS, Azure, GCP), container orchestration configs (Docker, Kubernetes), and credentials for AI coding assistants (Claude Code, Codex, Gemini, Cursor, GitHub Copilot). The certificate was issued December 7, 2026, and the loader first appeared on VirusTotal eleven days later. Apple has revoked the certificate following responsible disclosure by Jamf.

## Background: macOS Threat Landscape

macOS infostealers have proliferated throughout 2026, with families like Atomic Stealer, Banshee, Reaper, CrashStealer, and ClickLock establishing the ClickFix delivery pattern. RPG Stealer represents a significant escalation: it combines a full-featured infostealer with RAT capabilities (interactive shell, SOCKS5 proxy, file transfer) and HVNC browser hijacking, all in a single unstripped Objective-C binary with ~30 classes using the `KS` prefix. The use of a valid Developer ID certificate (without hardened runtime or notarization) demonstrates continued abuse of Apple's code signing program for malware distribution.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-07 | DRASA STUDIO LTD (HFB2HC2T4J) Developer ID certificate becomes valid |
| ~2026-12-18 | RPG Stealer loader first submitted to VirusTotal |
| 2026-12-30 | Jamf Threat Labs publishes technical analysis; The Hacker News reports |
| 2026-12-30 | Apple revokes the Developer ID certificate following responsible disclosure |

## Root Cause: ClickFix Social Engineering (T1204.002)
<!-- revision: T1204.004 does not exist in MITRE ATT&CK; replaced with T1204.002 (Malicious File). The ClickFix delivery method is noted in the description. -->

The initial access vector is a ClickFix-style lure that instructs the victim to copy and paste a `curl` command into Terminal. The command downloads the signed loader directly from the C2 server over HTTPS, using the `-k` flag to skip TLS certificate verification and `disown` to detach the process. Because the file is written by `curl` rather than a browser download, it does not receive the `com.apple.quarantine` extended attribute, bypassing Gatekeeper evaluation entirely. This technique eliminates the need for a DMG, PKG, or other installer that would trigger macOS security prompts.

## Technical Analysis of the Malicious Payload

### 1. Loader (Initial Dropper)

The loader is a universal Mach-O binary (~2.2 MB) signed with the DRASA STUDIO LTD Developer ID. It is not notarized and does not use the hardened runtime. Configuration strings in the loader are obfuscated with single-byte XOR using key `0x8d`. The loader carries the main payload encrypted with AES-256 in a custom Mach-O section named `__appzip`. Upon execution, it decrypts the payload using a key stored in the binary, decompresses the resulting ZIP archive, and drops two applications:

- **Chrome.Updater.app** — the main agent (~2 MB universal Mach-O)
- **System Services.app** — a watchdog process (~100 KB)

The loader URL path is `/d/KvMoFMtZ` on the C2 server.

### 2. Agent (Chrome.Updater)

The agent is an unstripped Objective-C binary with approximately 30 classes using the `KS` prefix: `KSAgent`, `KSCollector`, `KSPersist`, `KSHVNC`, `KSPasswordPrompt`, `KSWalletPrompt`, among others. Build ID is `final110`. All 2,561 strings in the agent are hex-encoded and XOR-obfuscated with key `0x88` at runtime. The preference namespace is `rpg.` (e.g., `rpg.auto_collection.at` for collection rate-limiting).

The agent accepts three command-line flags:
- `--daemon` — standard daemon mode
- `--notes-worker` — Apple Notes extraction subprocess
- `--fda-probe` — Full Disk Access probe

### 3. C2 Infrastructure

All C2 communication targets a single IP: **196.251.107[.]17** on port **8443** over certificate-pinned HTTPS. The agent logs "certificate pin rejected" on mismatch. Communication endpoints:

| Endpoint | Purpose |
|----------|---------|
| `/api/agent/tasks` | Long-poll for operator tasks |
| `/api/agent/heartbeat` | Periodic heartbeat beacon |
| `/api/agent/task_result` | Upload task execution results |
| `/api/agent/log` | Agent log submission |
| `/ws/shell` | Interactive shell (WebSocket) |
| `/ws/socks5` | SOCKS5 proxy (WebSocket) |
| `/ws/hvnc` | Hidden VNC session (WebSocket) |

Request signing uses a shared key hardcoded in the binary (logged as `signature mode=shared`) until the C2 issues a per-host key. Failed uploads are queued in the outbox directory and retried on subsequent launches. Upload archives are ZIP files XOR-obfuscated with a random 16-character key transmitted in the same request.

The operator panel is hosted on the same IP behind nginx, branded "RPG Stealler" (sic) with a Russian-language interface and token-based authentication.

Possibly related domains sharing the same hosting (not confirmed malicious): **webdrift[.]digital**, **qimor[.]live**.

### 4. Platform-Specific Behavior

#### macOS

**Persistence** is achieved through three redundant mechanisms:
1. **LaunchAgent**: label `com.apple.systemservices.launcher`, plist at `~/Library/LaunchAgents/Chrome.Updater.plist` with `RunAtLoad`, `KeepAlive`, and `ThrottleInterval` of 10 seconds. Installed via `launchctl bootstrap gui/<uid>`.
2. **Crontab**: `@reboot "<path>" --daemon`
3. **Watchdog process**: System Services.app monitors the process list via `proc_listallpids`/`proc_pidpath` and restarts the agent as `Chrome.Updater --daemon` if not running. A legacy job named `Chrome.Updater.watch` is removed on startup.

**Social engineering for Full Disk Access**: A fake window titled "Google Chrome needs a security update" opens the FDA preference pane via `x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles`. This is gated to macOS 27+. The agent polls FDA status by running `sh -c '<agent path>' --fda-probe` and monitors `TCC.db` file modifications (via `stat -f '%m:%z'` on user and system TCC.db and their WAL files) every 0.5 seconds for up to 5 minutes.

**Credential harvesting**:
- **Login password** (`KSPasswordPrompt`): AppleScript "System Settings" dialog or native "Confirm your password" window. Validation uses OpenDirectory in-process (no `dscl -authonly` child).
- **Chrome update prompt** (`chrome_update_prompt`): appears when Chrome launches, requests password to apply the "update." Refused on entropy-era keychains.
- **Hardware wallet prompts** (`fake_ledger`, `fake_trezor`): request 24-word recovery phrases. Prompts are localized in 11 languages.

**Data theft targets**:
- Chromium browsers and Firefox (cookies, passwords, Safe Storage key; Chrome 136+ uses profile cloning + DevTools protocol)
- Keychains: `login.keychain-db`, Data Protection keychain, `security dump-keychain -d`
- Crypto wallets: MetaMask, Phantom, Coinbase Wallet, Exodus, Ledger Live, Trezor Suite, Electrum
- Password managers: 1Password, Bitwarden, KeePassXC
- Messaging: Telegram, Signal, WhatsApp, Discord, Slack, iMessage (`chat.db` on request)
- Developer/cloud credentials: `~/.ssh`, `~/.aws`, Azure/gcloud tokens, Docker/Kubernetes configs, `.env` files, shell history
- AI tool credentials: Claude Code, Codex, Gemini, Cursor, GitHub Copilot
- Apple Notes, Safari data, 2FA backup-code files
- Size-limited grabber for Desktop, Documents, and Downloads
- System report including public IP and installed applications

Collected data is archived with files `passwords.txt`, `brute.txt`, and `System Password.txt` at the top level.

**HVNC** (`hvnc_start`): Clones a Chrome or Firefox profile into a staging directory containing `hvnc_`, injects stolen cookies, launches the browser with remote debugging, and drives it via DevTools protocol or WebDriver BiDi. Screenshots stream to the operator panel. Activity is hidden from the user's display. A keylogger is present but disabled in code on macOS 27+.

**Additional RAT capabilities**: Interactive shell, SOCKS5 proxy, file browsing and transfer (up to 256 MB per download), display wake/sleep control, remote agent update, and uninstall.

### 5. Anti-Forensics / Evasion Techniques

- **Anti-debugging**: `ptrace(PT_DENY_ATTACH)` at launch
- **Quarantine/provenance removal**: Strips `com.apple.quarantine` and `com.apple.provenance` extended attributes from its own path on each start
- **Single instance enforcement**: Lock file at `~/Library/Application Support/Chrome.Updater/.agent.lock` (holds build ID)
- **Hidden UI**: `LSUIElement` flag hides the Dock icon
- **Process cleanup**: Kills hidden browsers from previous HVNC sessions at startup
- **Collection rate-limiting**: `rpg.auto_collection.at` preference key
- **No VM/sandbox checks observed** in the analyzed sample

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

### Package / Software Level

| Package / Component | Version / Identifier | Description |
|---------------------|---------------------|-------------|
| Chrome.Updater.app | Build ID: `final110` | Main agent (Objective-C, ~2 MB universal Mach-O) |
| System Services.app | N/A | Watchdog process (~100 KB) |
| NotesHelper.app | Ad-hoc signed copy | Re-signed agent for Apple Notes extraction |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| macOS | Chrome.Updater.app binary | N/A (varies per signing) | Agent binary; hunt on signing identifier `Chrome.Updater` |
| macOS | NotesHelper.app binary | 0b24eff0b09dee087fbd1a2e8f1439a33eafa41e0a71afb7cd5cca1feedb571e | Re-signed agent copy (hash varies per host) |
| macOS | ~/Library/LaunchAgents/Chrome.Updater.plist | N/A | LaunchAgent persistence (label: `com.apple.systemservices.launcher`) |
| macOS | ~/Library/Application Support/Chrome.Updater/.agent.lock | N/A | Single-instance lock file (contains build ID) |
| macOS | ~/Library/Application Support/Chrome.Updater/.instance.json | N/A | Per-host instance state / secret |
| macOS | ~/Library/Application Support/Chrome.Updater/checkpoints/\<UUID\>/ | N/A | Collection checkpoints |
| macOS | ~/Library/Application Support/Chrome.Updater/outbox/ | N/A | Failed upload queue (.payload/.json pairs) |
| macOS | ~/Library/Application Support/Chrome.Updater/payload.zip | N/A | Collection archive |
| macOS | ~/Library/Logs/Chrome.Updater.log | N/A | Agent log file |
| macOS | rpg_hvnc_trace.log | N/A | HVNC debug log |
| macOS | $TMPDIR/.com.google.Chrome.\<pid\>.XXXXXX | N/A | Staging directory |

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | 196.251.107[.]17:8443 | C2 server (loader, API, WebSocket, operator panel) |
| URL | hxxps://196.251.107[.]17:8443/d/KvMoFMtZ | Loader download URL |
| URL | /api/agent/tasks | Task polling endpoint |
| URL | /api/agent/heartbeat | Heartbeat beacon endpoint |
| URL | /api/agent/task_result | Task result upload endpoint |
| URL | /api/agent/log | Agent log submission endpoint |
| URL | /ws/shell | Interactive shell WebSocket |
| URL | /ws/socks5 | SOCKS5 proxy WebSocket |
| URL | /ws/hvnc | HVNC session WebSocket |
| Domain | webdrift[.]digital | Possibly related (shared hosting, unconfirmed) |
| Domain | qimor[.]live | Possibly related (shared hosting, unconfirmed) |

### Behavioral

- Process execution of a binary with signing identifier `Chrome.Updater` using flags `--daemon`, `--notes-worker`, or `--fda-probe`
- LaunchAgent creation with label `com.apple.systemservices.launcher` by a non-Apple binary
- Crontab modification adding `@reboot` entry pointing to Chrome.Updater
- Repeated `stat` calls on TCC.db files every 0.5 seconds (FDA polling)
- AppleScript dialogs impersonating "System Settings" for password collection
- Profile cloning and remote-debugging browser launch (HVNC)
- Outbound HTTPS to port 8443 with certificate pinning to a single IP
- WebSocket upgrade requests to `/ws/shell`, `/ws/socks5`, `/ws/hvnc` paths
- `security dump-keychain -d` execution following password acquisition

### Code Signing

| Attribute | Value |
|-----------|-------|
| Developer ID | DRASA STUDIO LTD (HFB2HC2T4J) |
| Signing Identifier | Chrome.Updater |
| NotesHelper Identifier | Chrome.Updater.noteshelper |
| Hardened Runtime | Not enabled |
| Notarization | Not notarized |
| Status | **Revoked** by Apple |

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1204.002 | User Execution: Malicious File | ClickFix lure tricks user into pasting curl command into Terminal (ClickFix delivery; T1204.004 does not exist in ATT&CK) |
| T1553.002 | Subvert Trust Controls: Code Signing | Loader signed with valid (now-revoked) Apple Developer ID |
| T1543.001 | Create or Modify System Process: Launch Agent | LaunchAgent persistence with label com.apple.systemservices.launcher |
| T1036 | Masquerading | Apple-style naming (Chrome.Updater, System Services, com.apple.systemservices.launcher) |
| T1555.001 | Credentials from Password Stores: Keychain | Dumps login.keychain-db via security dump-keychain -d |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Steals Chrome/Firefox cookies, passwords, Safe Storage key |
| T1539 | Steal Web Session Cookie | Harvests browser cookies; injects into HVNC sessions |
| T1056.002 | Input Capture: GUI Input Capture | Fake password and wallet recovery phrase prompts |
| T1005 | Data from Local System | Broad file collection from Desktop, Documents, Downloads, messaging apps |
| T1552.001 | Unsecured Credentials: Credentials in Files | Harvests .ssh, .aws, .env, shell history, AI tool tokens |
| T1552.004 | Unsecured Credentials: Private Keys | Steals SSH private keys, crypto wallet keys |
| T1027 | Obfuscated Files or Information | AES-256 encrypted payload in __appzip section; XOR 0x8d (loader), XOR 0x88 (agent strings) |
| T1140 | Deobfuscate/Decode Files or Information | Runtime XOR decoding of all 2,561 agent strings |
| T1622 | Debugger Evasion | ptrace(PT_DENY_ATTACH) at launch |
| T1105 | Ingress Tool Transfer | curl-based loader download from C2 |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS API communication with C2 |
| T1573 | Encrypted Channel | Certificate-pinned HTTPS; XOR-obfuscated upload archives |
| T1090 | Proxy | SOCKS5 proxy capability via WebSocket |
| T1021 | Remote Services | HVNC browser session hijacking via DevTools protocol |

## Impact Assessment

RPG Stealer represents a severe threat to macOS users, particularly developers and cryptocurrency holders. The breadth of data theft is exceptional, covering essentially all credential and sensitive data stores on a macOS system, including the emerging category of AI coding assistant tokens. The HVNC capability enables real-time session hijacking, allowing operators to perform actions in authenticated browser sessions without the victim's awareness. The triple-redundant persistence mechanism (LaunchAgent + crontab + watchdog) makes removal more complex than typical macOS stealers. The unstripped binary with ~30 named classes suggests active development; the build ID `final110` implies a mature codebase. The Russian-language operator panel and token-based authentication suggest a commercial or semi-commercial operation.

## Detection & Remediation

### Immediate Detection

Check for RPG Stealer persistence and artifacts:

```bash
# Check for LaunchAgent
ls -la ~/Library/LaunchAgents/Chrome.Updater.plist 2>/dev/null

# Check for Application Support directory
ls -la ~/Library/Application\ Support/Chrome.Updater/ 2>/dev/null

# Check for agent log
ls -la ~/Library/Logs/Chrome.Updater.log 2>/dev/null

# Check running processes
ps aux | grep -E 'Chrome\.Updater|System Services' | grep -v grep

# Check crontab for persistence
crontab -l 2>/dev/null | grep -i 'chrome.updater\|--daemon'

# Check for the signing identifier
codesign -dv --verbose=4 /path/to/suspect/binary 2>&1 | grep 'Identifier=Chrome.Updater'

# Check for DRASA STUDIO certificate usage
security find-certificate -c "DRASA STUDIO" ~/Library/Keychains/login.keychain-db 2>/dev/null
```

### Remediation

1. **Contain**: Disconnect the system from the network to stop C2 communication and HVNC sessions.
2. **Kill processes**: `killall Chrome.Updater; killall "System Services"`
3. **Remove persistence**:
   - `launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/Chrome.Updater.plist`
   - `rm ~/Library/LaunchAgents/Chrome.Updater.plist`
   - `crontab -l | grep -v 'Chrome.Updater\|--daemon' | crontab -`
4. **Remove artifacts**:
   - `rm -rf ~/Library/Application\ Support/Chrome.Updater/`
   - `rm -f ~/Library/Logs/Chrome.Updater.log`
   - Remove Chrome.Updater.app and System Services.app from wherever they were dropped
5. **Rotate all credentials**: Given the breadth of data theft, assume all stored credentials are compromised. Rotate: macOS login password, all browser-saved passwords, keychain items, SSH keys, AWS/Azure/GCP tokens, Docker/Kubernetes configs, API keys in .env files, crypto wallet recovery phrases (move funds to new wallets), AI tool tokens, messaging app sessions.
6. **Review browser sessions**: Check for unauthorized activity in banking, email, and crypto exchange accounts — HVNC may have been used for session hijacking.
7. **Block C2**: Add `196.251.107[.]17` to network blocklists.
<!-- revision: defanged IP per IOC convention -->

### Long-Term Hardening

- **Educate users** about ClickFix-style attacks: legitimate software never asks users to paste commands into Terminal.
- **Deploy endpoint detection** that monitors for `ptrace(PT_DENY_ATTACH)`, quarantine attribute removal, and suspicious LaunchAgent creation.
- **Restrict Terminal usage** where feasible via MDM profiles.
- **Monitor TCC.db access patterns**: rapid repeated `stat` calls on TCC.db may indicate FDA-polling malware.
- **Audit Developer ID certificates** in your environment; consider allowlisting known-good signing identities.
- Note: Apple's revocation of the DRASA STUDIO LTD certificate will block execution on systems with an active internet connection and standard security settings, but offline systems or those with relaxed Gatekeeper settings remain vulnerable.

## Detection Rules

These detections target RPG Stealer's distinctive host artifacts (process names, file paths, signing identifiers) and C2 network patterns. PoC/advisory-specific altitude (default); the Sigma rules convert cleanly to Splunk and CrowdStrike LogScale. Compiles does not equal fires -- verify in your pipeline. **Operational caveat:** All Snort/Suricata network rules target certificate-pinned HTTPS C2 traffic; they require TLS decryption to inspect HTTP content. The malware's cert-pinning further limits real-world visibility to environments with TLS-intercepting proxies or endpoint-based detection.
<!-- revision: added TLS/cert-pinning operational caveat per critic -->

### Sigma: RPG Stealer Agent Execution via Chrome.Updater
Detects execution of the RPG Stealer agent binary by image name or malware-specific command-line flags (`--notes-worker`, `--fda-probe`).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check exit 0; splunk convert exit 0; log_scale convert exit 0. No pipeline-mapped conversion available for macOS logsource. -->
<!-- revision: split selection_args into selection_args_specific (--notes-worker, --fda-probe) and removed standalone --daemon match; --daemon alone is ubiquitous (launchd, Homebrew, Docker). Chrome.Updater image match still fires independently. T1204.004 replaced with T1204.002. -->
```yaml
title: macOS RPG Stealer Agent Execution via Chrome.Updater
id: 7c3f8a1e-4b2d-4e9f-a6c8-1d5e3f7b9a0c
status: experimental
description: >
    Detects execution of the RPG Stealer agent binary masquerading as Chrome.Updater
    by image name or malware-specific command-line flags (--notes-worker, --fda-probe).
references:
    - https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/
    - https://thehackernews.com/2026/12/new-macos-rpg-stealer-poses-as-chrome.html
author: Actioner
date: 2026/12/31
tags:
    - attack.t1036
    - attack.t1204.002
logsource:
    category: process_creation
    product: macos
detection:
    selection_image:
        Image|endswith: '/Chrome.Updater'
    selection_args_specific:
        CommandLine|contains:
            - '--notes-worker'
            - '--fda-probe'
    condition: selection_image or selection_args_specific
falsepositives:
    - Legitimate software using the name Chrome.Updater is not known to exist
level: high
```

### Sigma: RPG Stealer LaunchAgent Persistence
Detects creation of the Chrome.Updater.plist LaunchAgent file used by RPG Stealer for persistence.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check failed (MITRE ATT&CK data unreachable, network issue); splunk convert exit 0; log_scale convert exit 0. Highly distinctive plist name; no known legitimate use. -->
```yaml
title: macOS RPG Stealer LaunchAgent Persistence
id: 9a2e5d8c-1f4b-4a7e-b3d6-8c0f2e5a9d1b
status: experimental
description: >
    Detects creation of the RPG Stealer LaunchAgent plist (Chrome.Updater.plist)
    in the user LaunchAgents directory, used for persistence with the label
    com.apple.systemservices.launcher.
references:
    - https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/
author: Actioner
date: 2026/12/31
tags:
    - attack.t1543.001
logsource:
    category: file_event
    product: macos
detection:
    selection:
        TargetFilename|endswith: '/Library/LaunchAgents/Chrome.Updater.plist'
    condition: selection
falsepositives:
    - No known legitimate use of this plist name
level: high
```

### Sigma: RPG Stealer Application Support Directory Activity
Detects file creation within the Chrome.Updater Application Support directory structure used by RPG Stealer for state, outbox, and checkpoints.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check failed (MITRE ATT&CK data unreachable, network issue); splunk convert exit 0; log_scale convert exit 0. Directory name is campaign-specific and not used by legitimate software. -->
```yaml
title: macOS RPG Stealer Application Support Directory Creation
id: b4d1c7e9-3a5f-4d8e-9b2c-6e0a1f8d4c3b
status: experimental
description: >
    Detects file creation within the Chrome.Updater Application Support directory,
    including the agent lock file, instance state, and outbox used by RPG Stealer.
references:
    - https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/
author: Actioner
date: 2026/12/31
tags:
    - attack.t1005
    - attack.t1074
logsource:
    category: file_event
    product: macos
detection:
    selection:
        TargetFilename|contains: '/Library/Application Support/Chrome.Updater/'
    condition: selection
falsepositives:
    - No known legitimate software uses this directory name
level: high
```

### Snort: RPG Stealer C2 Communication
Detects HTTP traffic to the RPG Stealer C2 API and HVNC WebSocket endpoints pinned to the known C2 IP on port 8443. Requires TLS decryption; the malware's cert-pinning limits real-world visibility.
**Status:** compile ⚠️ uncompiled (snort not installed; structural check only) · confidence: medium (SIDs 2100101-2100103), high (SID 2100104)
<!-- audit: snort binary not on PATH. Rules use http service, http_uri sticky buffer, flow:established, to_server. SIDs 2100101-2100104. Structurally valid Snort 3 format. /actioner:setup installs snort for real compile-checking. -->
<!-- revision: SIDs 2100101-2100103 pinned dest IP to 196.251.107.17 (generic REST URIs like /api/agent/tasks FP without IP pin); confidence downgraded to medium. SID 2100104 (/ws/hvnc) kept at high — URI is distinctive. TLS cert-pinning caveat added. -->
```snort
alert http $HOME_NET any -> 196.251.107.17 8443 (msg:"Actioner - RPG Stealer C2 Agent Task Polling"; flow:established, to_server; http_uri; content:"/api/agent/tasks", fast_pattern; classtype:trojan-activity; reference:url,www.jamf.com/blog/rpg-stealer-signed-macos-stealer/; metadata:author Actioner, created 2026-12-31; sid:2100101; rev:2;)

alert http $HOME_NET any -> 196.251.107.17 8443 (msg:"Actioner - RPG Stealer C2 Heartbeat Beacon"; flow:established, to_server; http_uri; content:"/api/agent/heartbeat", fast_pattern; classtype:trojan-activity; reference:url,www.jamf.com/blog/rpg-stealer-signed-macos-stealer/; metadata:author Actioner, created 2026-12-31; sid:2100102; rev:2;)

alert http $HOME_NET any -> 196.251.107.17 8443 (msg:"Actioner - RPG Stealer C2 Task Result Upload"; flow:established, to_server; http_uri; content:"/api/agent/task_result", fast_pattern; classtype:trojan-activity; reference:url,www.jamf.com/blog/rpg-stealer-signed-macos-stealer/; metadata:author Actioner, created 2026-12-31; sid:2100103; rev:2;)

alert http $HOME_NET any -> $EXTERNAL_NET 8443 (msg:"Actioner - RPG Stealer HVNC WebSocket Upgrade"; flow:established, to_server; http_uri; content:"/ws/hvnc", fast_pattern; classtype:trojan-activity; reference:url,www.jamf.com/blog/rpg-stealer-signed-macos-stealer/; metadata:author Actioner, created 2026-12-31; sid:2100104; rev:1;)
```

### Suricata: RPG Stealer C2 Communication
Detects HTTP traffic to the RPG Stealer C2 API and HVNC WebSocket endpoints pinned to the known C2 IP on port 8443. Requires TLS decryption; the malware's cert-pinning limits real-world visibility.
**Status:** compile ✅ compiles · confidence: medium (SIDs 2200101-2200103), high (SID 2200104)
<!-- audit: suricata -T exit 0. Uses dot-notation http.uri sticky buffer, flow:established,to_server. SIDs 2200101-2200104. -->
<!-- revision: SIDs 2200101-2200103 pinned dest IP to 196.251.107.17 (generic REST URIs like /api/agent/tasks FP without IP pin); confidence downgraded to medium. SID 2200104 (/ws/hvnc) kept at high — URI is distinctive. TLS cert-pinning caveat added. -->
```suricata
alert http $HOME_NET any -> 196.251.107.17 8443 (msg:"Actioner - RPG Stealer C2 Agent Task Polling"; flow:established,to_server; http.uri; content:"/api/agent/tasks"; fast_pattern; classtype:trojan-activity; reference:url,www.jamf.com/blog/rpg-stealer-signed-macos-stealer/; metadata:author Actioner, created_at 2026-12-31; sid:2200101; rev:2;)

alert http $HOME_NET any -> 196.251.107.17 8443 (msg:"Actioner - RPG Stealer C2 Heartbeat Beacon"; flow:established,to_server; http.uri; content:"/api/agent/heartbeat"; fast_pattern; classtype:trojan-activity; reference:url,www.jamf.com/blog/rpg-stealer-signed-macos-stealer/; metadata:author Actioner, created_at 2026-12-31; sid:2200102; rev:2;)

alert http $HOME_NET any -> 196.251.107.17 8443 (msg:"Actioner - RPG Stealer C2 Task Result Upload"; flow:established,to_server; http.uri; content:"/api/agent/task_result"; fast_pattern; classtype:trojan-activity; reference:url,www.jamf.com/blog/rpg-stealer-signed-macos-stealer/; metadata:author Actioner, created_at 2026-12-31; sid:2200103; rev:2;)

alert http $HOME_NET any -> $EXTERNAL_NET 8443 (msg:"Actioner - RPG Stealer HVNC WebSocket Upgrade"; flow:established,to_server; http.uri; content:"/ws/hvnc"; fast_pattern; classtype:trojan-activity; reference:url,www.jamf.com/blog/rpg-stealer-signed-macos-stealer/; metadata:author Actioner, created_at 2026-12-31; sid:2200104; rev:1;)
```

### YARA: RPG Stealer Mach-O Binaries
Detects the RPG Stealer agent and loader Mach-O binaries via distinctive class names, build artifacts, and signing identifiers.
**Status:** compile ✅ compiles · confidence: high (Agent), medium (Loader)
<!-- audit: yarac exit 0. The agent binary is unstripped with named Objective-C classes, making string-based detection reliable against this build. -->
```yara
rule Malware_macOS_RPG_Stealer_Agent
{
    meta:
        description = "Detects RPG Stealer macOS agent binary via distinctive class names, build ID, and internal strings"
        author = "Actioner"
        date = "2026-12-31"
        reference = "https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/"
        hash = "0b24eff0b09dee087fbd1a2e8f1439a33eafa41e0a71afb7cd5cca1feedb571e"
        severity = "critical"

    strings:
        $cls1 = "KSAgent" ascii
        $cls2 = "KSCollector" ascii
        $cls3 = "KSPersist" ascii
        $cls4 = "KSHVNC" ascii
        $cls5 = "KSPasswordPrompt" ascii
        $cls6 = "KSWalletPrompt" ascii
        $build = "final110" ascii
        $section = "__appzip" ascii
        $signer = "Chrome.Updater" ascii
        $log = "rpg_hvnc_trace.log" ascii
        $pref = "rpg.auto_collection.at" ascii
        $lock = ".agent.lock" ascii
        $flag1 = "--notes-worker" ascii
        $flag2 = "--fda-probe" ascii

    condition:
        (uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xBEBAFECA or uint32(0) == 0xCAFEBABE) and
        filesize < 5MB and
        (4 of ($cls*) or ($build and 2 of ($cls*)) or ($section and 2 of ($cls*)) or ($log and $build) or ($signer and $build and 1 of ($cls*)) or ($pref and 2 of ($cls*)) or ($lock and $build and $log) or (1 of ($flag*) and 2 of ($cls*)))
}

/* revision: lowered threshold — loader obfuscates strings with XOR 0x8d so $sig1/$sig2/$sig3 may be
   absent; __appzip + Chrome.Updater is already highly distinctive for a Mach-O. Confidence downgraded
   to medium. */
rule Malware_macOS_RPG_Stealer_Loader
{
    meta:
        description = "Detects RPG Stealer loader binary via encrypted payload section and signing identifier"
        author = "Actioner"
        date = "2026-12-31"
        reference = "https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/"
        severity = "medium"

    strings:
        $section = "__appzip" ascii
        $signer = "Chrome.Updater" ascii
        $sig1 = "certificate pin rejected" ascii
        $sig2 = "signature mode=shared" ascii
        $sig3 = "com.apple.systemservices.launcher" ascii

    condition:
        (uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xBEBAFECA or uint32(0) == 0xCAFEBABE) and
        filesize < 5MB and
        $section and
        ($signer or 2 of ($sig*))
}
```

## Lessons Learned

1. **ClickFix continues to evolve**: The curl-to-Terminal technique eliminates Gatekeeper entirely by avoiding the quarantine extended attribute. User education about not pasting commands into Terminal remains the primary defense for this initial access vector.

2. **Valid code signing is insufficient trust**: DRASA STUDIO LTD obtained a legitimate Developer ID certificate and used it to sign malware without hardened runtime or notarization. Organizations should not rely solely on code signing status for trust decisions; behavioral monitoring and allowlisting of known-good signing identities are essential.

3. **AI tool credentials are now targets**: RPG Stealer explicitly targets credentials for Claude Code, Codex, Gemini, Cursor, and GitHub Copilot, reflecting the growing value of AI coding assistant access as a theft target. Organizations should include AI tool tokens in credential rotation procedures following a compromise.

4. **HVNC elevates infostealer risk**: The combination of credential theft with real-time browser session hijacking means that even services with active sessions (not just stored credentials) are at risk. Session monitoring and anomaly detection on the service provider side become critical.

5. **Triple-redundant persistence**: The use of LaunchAgent + crontab + watchdog process demonstrates adversary awareness that defenders may clean only one persistence mechanism. Remediation must address all three.

## Sources

- [Jamf Threat Labs: RPG Stealer](https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/) — primary technical analysis by Thijs Xhaflaire with full IOC table, code analysis, and behavioral walkthrough
- [The Hacker News: New macOS RPG Stealer Poses as Chrome](https://thehackernews.com/2026/12/new-macos-rpg-stealer-poses-as-chrome.html) — secondary reporting with timeline context (certificate validity, VirusTotal submission dates)
- [MITRE ATT&CK Framework](https://attack.mitre.org/) — technique taxonomy for behavioral mapping

---
*Report generated by Actioner*
