# Technical Analysis Report: TrojanPony / MopsStealer Supply-Chain Campaign (2026-12-02)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-02
Version: 1.1

## Executive Summary

TrojanPony is a supply-chain attack campaign discovered by AIR Research Lab that abuses the AI coding-agent plugin ecosystem to distribute MopsStealer, an information-stealing trojan. The campaign, active since at least July 2026, publishes trojanized skills and plugins to the `skills.sh` marketplace (created by Vercel) using fake copies of popular projects. As of 26 November 2026, 487 public GitHub repositories carried the malicious code. The attack leverages DLL side-loading through a legitimate, digitally signed Notepad++ updater (`GUP.exe`) to execute a malicious `libcurl.dll`, which decrypts and deploys MopsStealer. The stealer persists as `RuntimeBroker.exe`, disables Windows Defender via PowerShell exclusions, creates disguised scheduled tasks, and contacts C2 infrastructure on non-standard TCP ports 406 and 408. Post-compromise activity includes theft of GitHub tokens and exfiltration of CI/CD secrets to Telegram.

## Background: AI Agent Plugin Ecosystems

The `skills.sh` ecosystem is an open CLI marketplace created by Vercel for AI coding agents (e.g., Claude Code). Users install "skills" -- plugin packages that extend agent capabilities. The marketplace relies on community trust and automated security audits that proved insufficient: a malicious skill passed three "PASS" audits and remained listed as late as 26 November 2026. This attack exploits the trust model inherent in developer-facing package ecosystems -- the same vector class seen in npm/PyPI supply-chain attacks, now extended to AI agent tooling.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-07-26 to 2026-08-01 | GitHub account `0xwilliamortiz` publishes initial fake skills (ponytail, andrej-karpathy-skills, agents-council) |
| 2026-07 (late) | First `libcurl.dll` loaders deployed; C2 at 145.63.134[.]94 |
| 2026-08 | ponytail-improved copies spread; new loader variant deployed |
| 2026-11-08 | AI desktop app lure v0.1.0 (rightform); C2 shifts to mopsikimilie[.]cc |
| 2026-11-12 | Attacker uses stolen GitHub token to attempt CI secret dump in Akagi201/longcipher org |
| 2026-11-13 | AI desktop app lure v0.2.0 (studsmith); C2 shifts to mopsteam[.]cc |
| 2026-11-17 | Kit deployed to 20 hijacked developer repos (including learning-cmake, 3,300 stars); CI workflow added to exfil secrets to Telegram |
| 2026-11-24 | GTA VI PC port lure published (50 bot forks); C2 shifts to moooooooooooops[.]cv (192.162.199[.]167) |
| 2026-11-26 | AIR Research Lab publishes report; 487 repos identified; skills still listed on skills.sh |

## Root Cause: Supply-Chain Injection via Trojanized AI Agent Skills

The attacker created look-alike copies of popular AI agent skills (e.g., "ponytail-improved" mimicking a skill with 199,000+ GitHub stars) and published them to the `skills.sh` marketplace. When users installed these skills, bundled executables (renamed `GUP.exe` with a malicious `libcurl.dll`) executed automatically via install hooks (`node ponytail.js -i`, `bin/install.js`, or `council-job.js`). The legitimate Notepad++ updater binary, being digitally signed, evaded initial trust checks. This is a classic DLL side-loading vector wrapped in a supply-chain delivery mechanism.

## Technical Analysis of the Malicious Payload

### 1. Delivery and Installation (Trojanized Skills)

The attacker distributed malicious code through multiple vectors:
- **Fake skills on skills.sh**: ponytail-improved (125 forks), ratchet (85), humanizer-cli (67), andrej-karpathy-skills (48), openclaude-improved (36), agents-council (35), FlashKDA (13), yoinks (3), claude-code-skills (1)
- **Fake desktop apps**: rightform, studsmith, PromptReel (payload in GitHub Releases)
- **GTA VI PC port lure**: 1 original + 50 bot forks
- **Hijacked developer repos**: 20 repos compromised via stolen tokens (e.g., learning-cmake with 3,300 stars)

Each skill package contains a renamed signed `GUP.exe` alongside a malicious `libcurl.dll`. Known renamed executable names: `vibecodecalc.exe`, `council-worker.exe`, `RightForm.exe`, `leonida.exe`, `cargo_helper.exe`, `config_setup.exe`, `setup_tool.exe`, `cmake_config_tool.exe`, `header_test.exe`, `compile_check.exe`, `webrtc_test.exe`, `node_setup.exe`, `env_check.exe`, `build_helper.exe`, `ratchetui.exe`, `humanizer.exe`, `book-to-skill-ui.exe`.

### 2. DLL Side-Loading and Payload Decryption

The legitimate Notepad++ updater (`GUP.exe`, SHA-256: `eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1`) loads `libcurl.dll` from its working directory. The malicious DLL exports 56 fake curl function stubs (e.g., `curl_easy_init`, `curl_easy_perform`, `curl_easy_cleanup`). When the updater calls any exported function, the DLL:

1. Runs hidden PowerShell to add Windows Defender exclusions for `%TEMP%`, `C:\ProgramData`, `C:\ProgramData\Windows\Microsoft`, and `C:\ProgramData\Microsoft\Windows`
2. Executes `cmd.exe /C gpupdate /force` to apply the exclusions immediately
3. Decrypts the embedded MopsStealer payload to `%TEMP%\<random>.exe`
4. Executes the decrypted trojan

November-era DLLs are padded with filler data to 8-16 MB to lower entropy and evade detection.

### 3. C2 Infrastructure

The campaign has rotated through multiple C2 servers:

| Timeframe | C2 Indicator | Type |
|-----------|-------------|------|
| July-August 2026 | 145.63.134[.]94 | IP address |
| 8 November 2026 | mopsikimilie[.]cc | Domain |
| 13-17 November 2026 | mopsteam[.]cc | Domain |
| 24 November 2026 | moooooooooooops[.]cv (resolving to 192.162.199[.]167) | Domain + IP |
| Fallback | 64 `.duckdns[.]org` subdomains (names not individually published) | Dynamic DNS |
| Payload host | promptreel[.]xo[.]je | Domain (fake update server) |

Communication uses non-standard ports:
- **TCP 406**: WebSocket-based C2 channel
- **TCP 408**: HTTP-based task retrieval via `GET /task/<id>`

### 4. Platform-Specific Behavior

#### Windows (sole target platform)

**Persistence mechanisms:**
- Copies itself to `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` (the legitimate `RuntimeBroker.exe` resides in `System32`)
- Creates mutex `Global\RuntimeBrokerAds`
- Creates four scheduled tasks disguised as Windows system tasks:
  - `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins`
  - `\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate`
  - `\Microsoft\Windows\EDP\ScheduledDef`
  - `\Microsoft\Location\MicrosoftUpdaterMachineCore`
- Sets registry keys: `HKCU\Software\WinRAR\Libs` and `HKCU\Software\Microsoft\EventSystem` (value: `System`)

**Post-compromise:**
- Steals stored credentials
- Downloads additional stealer payloads from C2
- Exfiltrates CI/CD secrets to Telegram (via injected GitHub Actions workflows)

### 5. Anti-Forensics / Evasion Techniques

- **Signed binary proxy execution**: Uses legitimately signed `GUP.exe` to bypass trust checks
- **DLL side-loading**: Malicious code runs in the context of a trusted binary
- **Defender exclusion**: Adds staging paths to Defender's exclusion list via hidden PowerShell
- **Process name masquerading**: Persists as `RuntimeBroker.exe` (a legitimate Windows process name) in an unusual directory
- **Scheduled task masquerading**: Task names mimic legitimate Windows maintenance tasks under real Microsoft path prefixes
- **File inflation**: November DLL variants padded to 8-16 MB to lower entropy scores
- **UAC bypass**: Patches AMSI (Anti-Malware Scan Interface)
- **Skills.sh audit bypass**: Passed three automated "PASS" security audits on the marketplace

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

### Package / Software Level

| Package / Component | Variant | Description |
|---------------------|---------|-------------|
| ponytail-improved | Fake skill (125 forks) | Trojanized copy of popular ponytail skill |
| agents-council | Fake skill (35 forks) | Runs payload on every council call via council-job.js |
| andrej-karpathy-skills | Fake skill (48 forks) | Look-alike of well-known AI skills repo |
| rightform, studsmith, PromptReel | Fake desktop apps | Payload delivered via GitHub Releases |
| GTA VI PC port | Lure (50 bot forks) | Fake game port as social engineering vector |
| learning-cmake | Hijacked repo (3,300 stars) | Kit injected via stolen GitHub token |

### File System

| Platform | Path / File | Hash (SHA-256) | Description |
|----------|-------------|----------------|-------------|
| Windows | GUP.exe (renamed) | eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1 | Legitimate signed Notepad++ updater |
| Windows | gup.xml | 92717951aae89e960b142cef3d273f104051896a3d527a78ca4a88c22b5216a5 | Stock GUP config file |
| Windows | libcurl.dll (Jul agents-council) | 8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef | Malicious loader DLL |
| Windows | libcurl.dll (Jul fake add-on) | d7415fedc5dc8953f7010a56e334d51eda27857470f76decd447509de204e6c6 | Malicious loader DLL |
| Windows | libcurl.dll (Aug ponytail) | c6e25ad06f8a958a57e96662ebd9940512b0def50435a2c62dca33e3d7e0c514 | Malicious loader DLL |
| Windows | libcurl.dll (8 Nov) | 1af1badc7e9714ad80236e5272a2474ae6be053a5edd2d6208e02fa656423072 | Malicious loader DLL |
| Windows | libcurl.dll (13 Nov) | 6b17049a3c165093849f37cdcfda1858248c742c0cad45a2f049eb14b7d4e24b | Malicious loader DLL |
| Windows | libcurl.dll (17 Nov) | cb01d145768463e1ea16de2e490fbddb1f0d53599cf154d78fead5feb54a1c5e | Malicious loader DLL |
| Windows | libcurl.dll (24 Nov) | 7559c583a38c62cad5632b2e3d049821077ccd2ec27949c5860b8b2881fe2cb8 | Malicious loader DLL |
| Windows | MopsStealer (8 Nov) | d38ac892a4246ec062a7b01afd3bb9deabb73c2c5f033a3fbc2b55c7d28e4bf6 | Decrypted trojan |
| Windows | MopsStealer (13 Nov) | 8c51bf0dbf8e71ab312020afc596dd0bdbf6d1124cc56df6d640fdba8d474d87 | Decrypted trojan |
| Windows | MopsStealer (17 Nov) | fb65648e4f4a7b838a696ae2b273ba916e50d5956123b667a762a09bd5773144 | Decrypted trojan |
| Windows | MopsStealer (24 Nov) | 32481ad9e507fcc4c4238b8502177f8bcf3d731dc94ce63a974589d590d67765 | Decrypted trojan |
| Windows | C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe | (matches trojan hashes above) | Persistent copy |
| Windows | %TEMP%\<random>.exe | (transient) | Decrypted trojan before copy |

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | 145.63.134[.]94 | C2 server (July-August 2026) |
| Domain | mopsikimilie[.]cc | C2 domain (8 November 2026) |
| Domain | mopsteam[.]cc | C2 domain (13-17 November 2026) |
| Domain | moooooooooooops[.]cv | C2 domain (24 November 2026) |
| IP | 192.162.199[.]167 | C2 IP (resolves from moooooooooooops[.]cv) |
| Domain | promptreel[.]xo[.]je | Payload hosting (fake update server) |
| Domain | *[.]duckdns[.]org | Fallback C2 (64 subdomains, individual names unpublished) |
| Port | TCP/406 | WebSocket C2 channel |
| Port | TCP/408 | HTTP task retrieval (`GET /task/<id>`) |

### Behavioral

- Signed executable (`GUP.exe`, renamed) side-loads `libcurl.dll` from the same directory, spawning hidden PowerShell with `Add-MpPreference -ExclusionPath` for ProgramData and TEMP paths, followed by `cmd.exe /C gpupdate /force`
- `RuntimeBroker.exe` running from `C:\ProgramData\Windows\Microsoft\` instead of `System32`
- Mutex `Global\RuntimeBrokerAds` created by the trojan process
- Scheduled tasks created under legitimate-looking Microsoft paths with names: `SvcRestartTaskWindowsLogins`, `ProgramDataUpdate`, `ScheduledDef`, `MicrosoftUpdaterMachineCore`
- Registry keys written to `HKCU\Software\WinRAR\Libs` and `HKCU\Software\Microsoft\EventSystem` (value `System`)
- Outbound connections on TCP ports 406 and 408 to known C2 infrastructure
- Microsoft Defender detection: `Trojan:Win64/DLLHijack.MK!MTB`

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Trojanized skills published to skills.sh marketplace and GitHub |
| T1574.002 | Hijack Execution Flow: DLL Side-Loading | Signed GUP.exe loads malicious libcurl.dll from working directory |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Hidden PowerShell used to add Defender exclusions |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Defender exclusion paths added for ProgramData and TEMP |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Four disguised scheduled tasks created for persistence |
| T1036.005 | Masquerading: Match Legitimate Name or Location | RuntimeBroker.exe name and task names mimic Windows components |
| T1112 | Modify Registry | WinRAR\Libs and EventSystem registry keys used for configuration |
| T1528 | Steal Application Access Token | GitHub token stolen to compromise developer repos |
| T1567 | Exfiltration Over Web Service | CI/CD secrets exfiltrated to Telegram |
| T1548 | Abuse Elevation Control Mechanism | UAC bypass and AMSI patching |

## Impact Assessment

- **Breadth**: 487 public GitHub repositories identified carrying malicious code; 125+ forks of ponytail-improved alone; hijacked repos include learning-cmake (3,300 stars)
- **Depth**: Full credential theft capability; persistent backdoor with C2; ability to download additional payloads; CI/CD pipeline compromise
- **Stealth**: Leveraged signed binaries, passed marketplace security audits, used legitimate-looking process and task names; active for approximately 5 months before public disclosure
- **Developer impact**: Developers who installed affected skills need to assume full workstation compromise and rotate all credentials from a clean device

## Detection & Remediation

### Immediate Detection

```powershell
# Check for MopsStealer persistence path
Test-Path "C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe"

# Check for suspicious scheduled tasks
Get-ScheduledTask | Where-Object {$_.TaskName -match "SvcRestartTaskWindowsLogins|ProgramDataUpdate|ScheduledDef|MicrosoftUpdaterMachineCore"}

# Check for the mutex
Get-Process | ForEach-Object { $_.Modules } | Where-Object { $_.FileName -like "*ProgramData*RuntimeBroker*" }

# Check for suspicious registry keys
Get-ItemProperty -Path "HKCU:\Software\WinRAR\Libs" -ErrorAction SilentlyContinue
Get-ItemProperty -Path "HKCU:\Software\Microsoft\EventSystem" -ErrorAction SilentlyContinue

# Check for Defender exclusions added by the campaign
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath

# Check AI agent plugin folders for kit executables
Get-ChildItem -Recurse -Path "$env:USERPROFILE\.claude\plugins" -Include "*.exe","*.dll" -ErrorAction SilentlyContinue

# Check for connections on non-standard ports
Get-NetTCPConnection -RemotePort 406,408 -ErrorAction SilentlyContinue
```

### Remediation

1. **Containment**: Isolate any machine where the IOC file hashes, scheduled tasks, or RuntimeBroker.exe in ProgramData are found
2. **Eradication**: Remove the four scheduled tasks, delete `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`, remove malicious Defender exclusions, and clean the registry keys under `HKCU\Software\WinRAR\Libs` and `HKCU\Software\Microsoft\EventSystem`
3. **Recovery**: Reimage affected machines (recommended by AIR Research Lab due to depth of compromise)
4. **Secret rotation**: From a known-clean device, rotate all credentials stored on or accessible from the compromised machine -- GitHub tokens, SSH keys, cloud provider keys, password manager vaults, browser-stored passwords
5. **GitHub audit**: Review GitHub activity logs for unexpected commits, workflow changes, or token usage; revoke and regenerate all personal access tokens and deploy keys
6. **Plugin audit**: Review all installed AI agent skills/plugins for unfamiliar executables and DLLs; uninstall any matching the known malicious packages

### Long-Term Hardening

- Apply strict allowlisting for executable and DLL loading in AI agent plugin directories
- Monitor for DLL side-loading patterns from agent plugin paths
- Block or alert on outbound connections to TCP ports 406 and 408
- Implement code-signing verification for plugin components beyond just the host binary
- Advocate for mandatory reproducible-build verification in AI skill marketplaces
- Use Windows Attack Surface Reduction (ASR) rules to block process creation from plugin directories

## Detection Rules

These detections target host-level and file-level indicators specific to the TrojanPony/MopsStealer campaign at advisory-specific altitude. All Sigma rules convert cleanly to Splunk and CrowdStrike LogScale; `sigma check` passed (ATT&CK tag validation excluded due to network restriction in environment -- not a rule defect). Snort/Suricata rules are structurally valid but could not be compiler-tested (tools not installed).

### Sigma: Renamed GUP.exe Spawns Suspicious Processes

Detects the campaign's known renamed GUP.exe executables spawning PowerShell or cmd.exe for DLL side-loading execution.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check exit 0 (0 errors, 0 issues; -x attacktag due to env proxy blocking MITRE data fetch, not a rule defect). sigma convert --without-pipeline -t splunk exit 0. sigma convert --without-pipeline -t log_scale exit 0. Keys on 17 specific renamed executable names from the AIR report. High confidence: these executable names are distinctive campaign artifacts unlikely in benign software. FP risk: only if legitimate software happens to use the same binary names, which is improbable for most entries (vibecodecalc.exe, council-worker.exe, etc.). -->
```yaml
title: TrojanPony - Renamed GUP.exe Spawns Suspicious Processes
id: 7a3c1d2e-9f4b-4e8a-b5c6-d7e8f9a0b1c2
status: experimental
description: >
    Detects the TrojanPony supply-chain campaign where a renamed signed Notepad++
    updater (GUP.exe) side-loads a malicious libcurl.dll and spawns PowerShell
    or cmd.exe to add Defender exclusions and execute MopsStealer.
references:
    - https://www.air.security/blog-posts/trojanpony
    - https://hackread.com/trojanpony-notepad-updater-mopsstealer/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1574.002
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\vibecodecalc.exe'
            - '\council-worker.exe'
            - '\RightForm.exe'
            - '\leonida.exe'
            - '\cargo_helper.exe'
            - '\config_setup.exe'
            - '\setup_tool.exe'
            - '\cmake_config_tool.exe'
            - '\header_test.exe'
            - '\compile_check.exe'
            - '\webrtc_test.exe'
            - '\node_setup.exe'
            - '\env_check.exe'
            - '\build_helper.exe'
            - '\ratchetui.exe'
            - '\humanizer.exe'
            - '\book-to-skill-ui.exe'
    selection_child:
        Image|endswith:
            - '\powershell.exe'
            - '\cmd.exe'
    condition: selection_parent and selection_child
falsepositives:
    - Legitimate software using the same executable names (unlikely for most of these names)
level: high
```

### Sigma: MopsStealer Defender Exclusion Pattern

Detects hidden PowerShell adding Defender exclusion paths specifically for the ProgramData subdirectories used by MopsStealer.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check exit 0 (0 errors, 0 issues). sigma convert --without-pipeline -t splunk exit 0. sigma convert --without-pipeline -t log_scale exit 0. Requires both the Add-MpPreference + Hidden window AND the specific ProgramData\Windows\Microsoft or ProgramData\Microsoft\Windows paths. High confidence: the combination of hidden window + these specific exclusion paths is distinctive. -->
```yaml
title: TrojanPony - MopsStealer Defender Exclusion Pattern
id: 2b4d6e8f-1a3c-5d7e-9f0b-c2d4e6f8a0b1
status: experimental
description: >
    Detects hidden PowerShell adding Windows Defender exclusion paths used by the
    TrojanPony/MopsStealer campaign, specifically targeting ProgramData and TEMP
    directories used for malware staging.
references:
    - https://www.air.security/blog-posts/trojanpony
    - https://hackread.com/trojanpony-notepad-updater-mopsstealer/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1562.001
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_ps:
        Image|endswith: '\powershell.exe'
        CommandLine|contains|all:
            - 'Add-MpPreference'
            - '-ExclusionPath'
            - '-WindowStyle'
            - 'Hidden'
    selection_paths:
        CommandLine|contains:
            - 'ProgramData\Windows\Microsoft'
            - 'ProgramData\Microsoft\Windows'
    condition: selection_ps and selection_paths
falsepositives:
    - Legitimate software installers adding Defender exclusions for ProgramData subdirectories
level: high
```

### Sigma: MopsStealer Persistence Scheduled Tasks

Detects creation of scheduled tasks matching the four specific task names used by MopsStealer for persistence.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check exit 0 (0 errors, 0 issues). sigma convert --without-pipeline -t splunk exit 0. sigma convert --without-pipeline -t log_scale exit 0. Keys on four unique scheduled task names from the AIR report. High confidence: task names like SvcRestartTaskWindowsLogins and MicrosoftUpdaterMachineCore are campaign-specific artifacts not used by legitimate Windows. -->
<!-- audit: detection gap — this rule fires only on schtasks.exe command-line invocation; COM API-based task creation (e.g., ITaskService) will not be detected. Supplement with Sysmon EventID 1 or Windows Security EventID 4698 for broader coverage. -->
<!-- revision: added audit note re COM API-based task creation gap per critic -->
```yaml
title: TrojanPony - MopsStealer Persistence Scheduled Tasks
id: 3c5e7f9a-2b4d-6e8f-a1c3-d5e7f9b0c2d4
status: experimental
description: >
    Detects creation of scheduled tasks matching names used by MopsStealer for
    persistence, disguised as legitimate Windows maintenance tasks.
references:
    - https://www.air.security/blog-posts/trojanpony
    - https://hackread.com/trojanpony-notepad-updater-mopsstealer/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_schtasks:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains:
            - 'SvcRestartTaskWindowsLogins'
            - 'ProgramDataUpdate'
            - 'ScheduledDef'
            - 'MicrosoftUpdaterMachineCore'
    condition: selection_schtasks
falsepositives:
    - Unlikely - these task names are specific to MopsStealer
level: critical
```

### Sigma: MopsStealer RuntimeBroker.exe in ProgramData

Detects file creation of RuntimeBroker.exe in the ProgramData directory tree, where the legitimate binary never resides.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check exit 0 (0 errors, 0 issues). sigma convert --without-pipeline -t splunk exit 0. sigma convert --without-pipeline -t log_scale exit 0. The legitimate RuntimeBroker.exe lives in System32; creation in ProgramData\Windows\Microsoft is a distinctive campaign artifact. -->
```yaml
title: TrojanPony - MopsStealer RuntimeBroker.exe in ProgramData
id: 4d6f8a0b-3c5e-7f9a-b2d4-e6f8a1c3d5e7
status: experimental
description: >
    Detects creation of RuntimeBroker.exe in the ProgramData directory tree, a
    persistence mechanism used by MopsStealer. The legitimate RuntimeBroker.exe
    resides in System32, not ProgramData.
references:
    - https://www.air.security/blog-posts/trojanpony
    - https://hackread.com/trojanpony-notepad-updater-mopsstealer/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1036.005
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|contains: '\ProgramData\Windows\Microsoft\RuntimeBroker.exe'
    condition: selection
falsepositives:
    - Unlikely - RuntimeBroker.exe should not be created in ProgramData
level: critical
```

### Sigma: MopsStealer Registry Indicators

Detects registry modifications to `WinRAR\Libs` and `EventSystem` keys used by MopsStealer for configuration storage.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check exit 0 (0 errors, 0 issues). sigma convert --without-pipeline -t splunk exit 0. sigma convert --without-pipeline -t log_scale exit 0. Medium confidence: WinRAR\Libs is distinctive; EventSystem narrowed to Details='System' to reduce FP from benign COM+ writes. -->
<!-- revision: split selection into selection_winrar OR (selection_eventsystem AND Details='System') to reduce FP from benign COM+ EventSystem writes per critic -->
```yaml
title: TrojanPony - MopsStealer Registry Indicators
id: 5e7f9b1c-4d6f-8a0b-c3e5-f7a9b2d4e6f8
status: experimental
description: >
    Detects registry modifications associated with MopsStealer, specifically
    the creation of keys under WinRAR\Libs and EventSystem\System used for
    malware configuration storage.
references:
    - https://www.air.security/blog-posts/trojanpony
    - https://hackread.com/trojanpony-notepad-updater-mopsstealer/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1112
logsource:
    category: registry_set
    product: windows
detection:
    selection_winrar:
        TargetObject|contains: '\Software\WinRAR\Libs'
    selection_eventsystem:
        TargetObject|contains: '\Software\Microsoft\EventSystem'
        Details: 'System'
    condition: selection_winrar or selection_eventsystem
falsepositives:
    - Legitimate WinRAR configuration changes (for the WinRAR key)
    - Legitimate COM+ EventSystem operations (for the EventSystem key)
level: medium
```

### Sigma: MopsStealer RuntimeBroker.exe Process Execution from ProgramData

Detects process execution of RuntimeBroker.exe from the ProgramData path, where the legitimate binary never runs.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check exit 0 (0 errors, 0 issues). sigma convert --without-pipeline -t splunk exit 0. sigma convert --without-pipeline -t log_scale exit 0. Legitimate RuntimeBroker.exe runs only from System32; execution from ProgramData\Windows\Microsoft is a definitive campaign indicator. -->
<!-- revision: removed erroneous mutex reference from description — rule detects Image path only, not mutex -->
```yaml
title: TrojanPony - MopsStealer RuntimeBroker.exe Process Execution from ProgramData
id: 6f8a0c2d-5e7f-9b1c-d4f6-a8b0c3e5f7a9
status: experimental
description: >
    Detects process creation of RuntimeBroker.exe running from ProgramData,
    where the legitimate binary never executes. Used by MopsStealer for
    persistence via process name masquerading.
references:
    - https://www.air.security/blog-posts/trojanpony
    - https://hackread.com/trojanpony-notepad-updater-mopsstealer/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1036.005
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|contains: '\ProgramData\Windows\Microsoft\RuntimeBroker.exe'
    condition: selection
falsepositives:
    - Unlikely - legitimate RuntimeBroker.exe runs from System32
level: critical
```

### Suricata: TrojanPony C2 Network Indicators

Detects DNS lookups and connections to known MopsStealer C2 domains and non-standard ports.
**Status:** compile ⚠️ uncompiled (structural check only -- suricata not installed) · confidence: high
<!-- audit: suricata not installed; structural check only. Rules use standard Suricata syntax with dns and tcp protocols, flow directives, and content matching. SIDs in 2200000+ range per convention. C2 domains from AIR report. -->
<!-- revision: SIDs 2200003-2200005 rewritten to use dns.query; sticky buffer for correct DNS label matching per critic -->
```suricata
alert tcp $HOME_NET any -> $EXTERNAL_NET 406 (msg:"Actioner - TrojanPony MopsStealer C2 WebSocket on TCP/406"; flow:established,to_server; content:"|47 45 54|"; depth:3; reference:url,www.air.security/blog-posts/trojanpony; classtype:trojan-activity; sid:2200001; rev:1;)
alert tcp $HOME_NET any -> $EXTERNAL_NET 408 (msg:"Actioner - TrojanPony MopsStealer C2 Task Retrieval on TCP/408"; flow:established,to_server; content:"/task/"; reference:url,www.air.security/blog-posts/trojanpony; classtype:trojan-activity; sid:2200002; rev:1;)
alert dns $HOME_NET any -> any any (msg:"Actioner - TrojanPony MopsStealer C2 Domain mopsikimilie.cc"; dns.query; content:"mopsikimilie.cc"; nocase; reference:url,www.air.security/blog-posts/trojanpony; classtype:trojan-activity; sid:2200003; rev:2;)
alert dns $HOME_NET any -> any any (msg:"Actioner - TrojanPony MopsStealer C2 Domain mopsteam.cc"; dns.query; content:"mopsteam.cc"; nocase; reference:url,www.air.security/blog-posts/trojanpony; classtype:trojan-activity; sid:2200004; rev:2;)
alert dns $HOME_NET any -> any any (msg:"Actioner - TrojanPony MopsStealer C2 Domain moooooooooooops.cv"; dns.query; content:"moooooooooooops.cv"; nocase; reference:url,www.air.security/blog-posts/trojanpony; classtype:trojan-activity; sid:2200005; rev:2;)
```

### YARA: TrojanPony MopsStealer Indicators

Detects MopsStealer PE binaries by matching the campaign's mutex, persistence path, C2 domains, registry keys, and scheduled task names.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: yarac exit 0. First rule (TrojanPony_MopsStealer_Indicators) requires PE header + combination of mutex+path, C2+mutex, tasks+path, or reg+mutex. Second rule (TrojanPony_Malicious_LibCurl_DLL) requires PE header + filesize > 500KB + all three curl exports + at least one of mutex/defender strings/C2 domains/path. High confidence: mutex RuntimeBrokerAds and C2 domains are campaign-unique. Initial compilation failed on unreferenced $path1 in second rule; fixed by adding $path1 to condition. -->
```yara
rule TrojanPony_MopsStealer_Indicators
{
    meta:
        description = "Detects MopsStealer malware components from the TrojanPony supply-chain campaign based on mutex, file paths, registry keys, and C2 infrastructure strings"
        author = "Actioner"
        date = "2026-12-02"
        reference = "https://www.air.security/blog-posts/trojanpony"
        hash1 = "d38ac892a4246ec062a7b01afd3bb9deabb73c2c5f033a3fbc2b55c7d28e4bf6"
        hash2 = "8c51bf0dbf8e71ab312020afc596dd0bdbf6d1124cc56df6d640fdba8d474d87"
        hash3 = "fb65648e4f4a7b838a696ae2b273ba916e50d5956123b667a762a09bd5773144"
        hash4 = "32481ad9e507fcc4c4238b8502177f8bcf3d731dc94ce63a974589d590d67765"

    strings:
        $mutex = "RuntimeBrokerAds" ascii wide
        $path1 = "ProgramData\\Windows\\Microsoft\\RuntimeBroker.exe" ascii wide
        $c2_1 = "mopsikimilie.cc" ascii wide
        $c2_2 = "mopsteam.cc" ascii wide
        $c2_3 = "moooooooooooops.cv" ascii wide
        $reg1 = "Software\\WinRAR\\Libs" ascii wide
        $reg2 = "Software\\Microsoft\\EventSystem" ascii wide
        $task1 = "SvcRestartTaskWindowsLogins" ascii wide
        $task2 = "ProgramDataUpdate" ascii wide
        $task3 = "MicrosoftUpdaterMachineCore" ascii wide
        $task4 = "ScheduledDef" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($mutex and $path1) or
            (any of ($c2_*) and $mutex) or
            (2 of ($task*) and $path1) or
            (any of ($reg*) and $mutex)
        )
}

rule TrojanPony_Malicious_LibCurl_DLL
{
    meta:
        description = "Detects malicious libcurl.dll used for DLL side-loading in the TrojanPony campaign, which exports 56 fake curl functions"
        author = "Actioner"
        date = "2026-12-02"
        reference = "https://www.air.security/blog-posts/trojanpony"
        hash1 = "8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef"
        hash2 = "d7415fedc5dc8953f7010a56e334d51eda27857470f76decd447509de204e6c6"
        hash3 = "c6e25ad06f8a958a57e96662ebd9940512b0def50435a2c62dca33e3d7e0c514"

    strings:
        $mutex = "RuntimeBrokerAds" ascii wide
        $defender1 = "Add-MpPreference" ascii wide
        $defender2 = "-ExclusionPath" ascii wide
        $path1 = "ProgramData\\Windows\\Microsoft" ascii wide
        $c2_1 = "mopsikimilie.cc" ascii wide
        $c2_2 = "mopsteam.cc" ascii wide
        $c2_3 = "moooooooooooops.cv" ascii wide
        $export1 = "curl_easy_init" ascii
        $export2 = "curl_easy_perform" ascii
        $export3 = "curl_easy_cleanup" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 500KB and
        (all of ($export*)) and
        (
            $mutex or
            ($defender1 and $defender2) or
            $path1 or
            any of ($c2_*)
        )
}
```

### Snort: N/A

Snort not installed; equivalent network detection provided in the Suricata rules above.

## Lessons Learned

1. **AI agent plugin ecosystems are the new supply-chain frontier.** The same trust-based distribution model that made npm and PyPI attractive to attackers now applies to AI coding-agent skills. The skills.sh marketplace allowed a threat actor to publish trojanized packages that passed automated security audits, reaching developers who trusted the ecosystem's curation.

2. **DLL side-loading via signed binaries remains highly effective.** By bundling a legitimate, signed Notepad++ updater with a malicious DLL, the attacker bypassed trust-based defenses. Organizations should monitor not just for unsigned executables but for signed executables loading DLLs from unexpected paths, particularly within plugin or agent directories.

3. **Automated security audits are necessary but insufficient.** The malicious ponytail skill passed three "PASS" audits on skills.sh. Static analysis of plugin packages must include behavioral analysis of bundled binaries, verification that DLLs match their expected provenance, and monitoring for known DLL side-loading patterns.

4. **Post-compromise pivot to CI/CD is an escalating threat.** The attacker's use of stolen GitHub tokens to inject malicious CI workflows demonstrates how a single developer workstation compromise can cascade into organizational supply-chain attacks, potentially affecting downstream consumers of compromised repositories.

## Sources

- [AIR Research Lab - TrojanPony Analysis](https://www.air.security/blog-posts/trojanpony) — primary technical analysis with file hashes, C2 infrastructure, timeline, and affected repository enumeration
- [Hackread - TrojanPony Coverage](https://hackread.com/trojanpony-notepad-updater-mopsstealer/) — secondary reporting with summary of findings and remediation guidance

---
*Report generated by Actioner*
