# TrojanPony Campaign / MopsStealer Supply Chain Attack

**Date:** 2026-12-01
**Status:** FINAL
**TLP:** CLEAR
**Author:** Actioner Research Agent

---

## Executive Summary

The TrojanPony campaign is an active supply chain attack targeting software developers through 487 public GitHub repositories distributing trojanized coding-agent skills and plugins. Active since July 2026 and identified by AIR Research Lab, the campaign abuses DLL side-loading via a legitimately signed Notepad++ updater (GUP.exe) to deliver MopsStealer, a modular infostealer that persists via scheduled tasks, evades defenses through Defender exclusion manipulation and AMSI patching, and exfiltrates credentials and developer tokens. The campaign has escalated from fake skill repositories to hijacking established developer projects via stolen GitHub tokens, with at least one compromised organization (longcipher) and a trusted repository with 3,300 stars (learning-cmake) confirmed affected.

---

## Background: Notepad++ Update Mechanism

Notepad++ ships with GUP (Generic Updater), a signed Windows executable (`GUP.exe`) that checks for and applies updates. GUP dynamically loads `libcurl.dll` for HTTP operations. The TrojanPony campaign exploits this trust relationship by renaming GUP.exe to innocuous filenames (e.g., `vibecodecalc.exe`, `council-worker.exe`) and shipping a malicious `libcurl.dll` alongside it. Because GUP.exe carries a valid digital signature from the Notepad++ project, it passes most allowlisting and reputation checks, making the side-loaded DLL execution largely invisible to endpoint protection.

---

## Technical Analysis

### Supply Chain Vector

The attack operates through three escalating distribution waves:

1. **Wave 1 (July 2026):** The attacker account `0xwilliamortiz` published fake coding-agent skills (`agents-council`, `andrej-karpathy-skills`) on GitHub and skills.sh (Vercel's open skill directory). The fake skills retained original tool functionality while embedding a hidden malware installer.

2. **Wave 2 (August 2026):** Fake "improved" copies of the popular `ponytail` skill (199,000+ GitHub stars) were published as `ponytail-improved`, along with `ratchet`, `humanizer-cli`, and `openclaude-improved` forks.

3. **Wave 3 (November 2026):** The campaign expanded to AI-app lures (`rightform`, `studsmith`, `PromptReel`), a fake GTA VI PC port, and critically, hijacked legitimate developer repositories using stolen GitHub tokens. The developer account `Akagi201` in organization `longcipher` was compromised, with malware injected into 20 repositories on November 17, including `learning-cmake` (3,300 stars).

By November 26, 2026, 487 public repositories were confirmed affected: 413 skill forks, 50 bot forks of the GTA VI lure, 20 hijacked developer repos, 3 AI-app lures, and 1 GTA VI lure. A malicious skill remained listed on skills.sh with all three audit checks passing as of November 26.

### Loader Mechanism

The loader chain operates as follows:

1. **Execution trigger:** User installs or runs the trojanized skill (e.g., `node ponytail.js -i`, `bin/install.js`, or `council-job.js`), which launches the renamed signed GUP.exe.

2. **DLL side-loading:** GUP.exe loads `libcurl.dll` from its own directory. The malicious DLL exports 56 fake curl functions to satisfy the import table.

3. **Defense evasion:** The DLL spawns hidden PowerShell to add Windows Defender exclusions:
   ```
   powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath $env:TEMP"
   powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData','C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'"
   cmd.exe /C gpupdate /force
   ```

4. **Payload delivery:** The DLL decrypts the MopsStealer payload to `%TEMP%\<random>.exe` and executes it.

5. **Installation:** MopsStealer copies itself to `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` (mimicking the legitimate `System32\RuntimeBroker.exe`).

November-wave DLLs are padded with filler text to 8-16 MB to maintain low entropy and evade static analysis heuristics.

Example file layout in a trojanized skill:
```
~/.claude/plugins/marketplaces/ponytail/skills/ponytail/
├── vibecodecalc.exe   # Renamed GUP.exe (legitimately signed)
└── libcurl.dll        # Malicious loader
```

### MopsStealer Capabilities

- **Persistence:** Four scheduled tasks disguised as Windows system tasks:
  - `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins`
  - `\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate`
  - `\Microsoft\Windows\EDP\ScheduledDef`
  - `\Microsoft\Location\MicrosoftUpdaterMachineCore`
- **Defense evasion:** UAC bypass, AMSI patching, Defender exclusion manipulation
- **Mutex:** `Global\RuntimeBrokerAds`
- **Registry keys:** `HKCU\Software\WinRAR\Libs`, `HKCU\Software\Microsoft\EventSystem` (value `System`)
- **Modularity:** Downloads additional stealer modules from C2
- **Credential theft:** Targets developer credentials, GitHub tokens, and CI/CD secrets
- **CI/CD abuse:** Injects workflows to exfiltrate CI secrets to Telegram

### C2 Infrastructure

| Indicator | Period | Notes |
|-----------|--------|-------|
| `145.63.134[.]94` | Jul-Aug 2026 | Initial C2 |
| `mopsikimilie[.]cc` | 8 Nov 2026 | Same `/task/` URI pattern |
| `mopsteam[.]cc` | 13-17 Nov 2026 | Active C2 |
| `moooooooooooops[.]cv` -> `192.162.199[.]167` | 24 Nov 2026 | Latest C2 |
| `promptreel.xo[.]je` | Nov 2026 | Fake-update payload host |
| `*.duckdns[.]org` (64 names) | Ongoing | Fallback C2 |

Communication uses TCP port 406 (WebSocket) and TCP port 408 (`GET /task/<id>`).

---

## Indicators of Compromise

### File Hashes (SHA-256)

**Malicious libcurl.dll Loader:**
| Hash | Campaign Wave |
|------|---------------|
| `8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef` | agents-council (Jul) |
| `d7415fedc5dc8953f7010a56e334d51eda27857470f76decd447509de204e6c6` | Fake add-ons (Jul) |
| `c6e25ad06f8a958a57e96662ebd9940512b0def50435a2c62dca33e3d7e0c514` | ponytail-improved (Aug) |
| `1af1badc7e9714ad80236e5272a2474ae6be053a5edd2d6208e02fa656423072` | AI-app lure v0.1.0 (8 Nov) |
| `6b17049a3c165093849f37cdcfda1858248c742c0cad45a2f049eb14b7d4e24b` | AI-app lure v0.2.0 (13 Nov) |
| `cb01d145768463e1ea16de2e490fbddb1f0d53599cf154d78fead5feb54a1c5e` | longcipher repos (17 Nov) |
| `7559c583a38c62cad5632b2e3d049821077ccd2ec27949c5860b8b2881fe2cb8` | GTA VI lure (24 Nov) |

**MopsStealer Trojan (Stage 2):**
| Hash | Build Date |
|------|-----------|
| `d38ac892a4246ec062a7b01afd3bb9deabb73c2c5f033a3fbc2b55c7d28e4bf6` | 8 Nov |
| `8c51bf0dbf8e71ab312020afc596dd0bdbf6d1124cc56df6d640fdba8d474d87` | 13 Nov |
| `fb65648e4f4a7b838a696ae2b273ba916e50d5956123b667a762a09bd5773144` | 17 Nov |
| `32481ad9e507fcc4c4238b8502177f8bcf3d731dc94ce63a974589d590d67765` | 24 Nov |

**Legitimate GUP.exe (abused for side-loading):**
| Hash | Description |
|------|-------------|
| `eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1` | Renamed Notepad++ updater |

**Stock gup.xml:**
| Hash | Description |
|------|-------------|
| `92717951aae89e960b142cef3d273f104051896a3d527a78ca4a88c22b5216a5` | GUP configuration file |

### Network Indicators

- `145.63.134[.]94` (C2, Jul-Aug)
- `192.162.199[.]167` (C2, 24 Nov)
- `mopsikimilie[.]cc` (C2 domain)
- `mopsteam[.]cc` (C2 domain)
- `moooooooooooops[.]cv` (C2 domain)
- `promptreel.xo[.]je` (payload host)
- `*.duckdns[.]org` (fallback C2, 64 subdomains; full list available in the AIR Research Lab report [2])
- TCP port 406 (WebSocket C2)
- TCP port 408 (task retrieval C2, path `/task/<id>`)

### Host Indicators

- **File:** `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`
- **File:** `%TEMP%\<random>.exe` (initial payload drop)
- **File:** `libcurl.dll` adjacent to renamed GUP.exe in skill/plugin directories
- **Mutex:** `Global\RuntimeBrokerAds`
- **Registry:** `HKCU\Software\WinRAR\Libs`
- **Registry:** `HKCU\Software\Microsoft\EventSystem` value `System`
- **Defender alert:** `Trojan:Win64/DLLHijack.MK!MTB` (detection name referenced in AIR Research Lab report [2])

### Renamed GUP.exe Filenames

`vibecodecalc.exe`, `council-worker.exe`, `RightForm.exe`, `leonida.exe`, `cargo_helper.exe`, `cmake_config_tool.exe`, `ratchetui.exe`, `humanizer.exe`, `book-to-skill-ui.exe`

Additional generic names observed but excluded from detection rules due to false-positive risk on developer machines: `config_setup.exe`, `setup_tool.exe`, `header_test.exe`, `compile_check.exe`, `webrtc_test.exe`, `node_setup.exe`, `env_check.exe`, `build_helper.exe`

### Scheduled Task Names

- `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins`
- `\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate`
- `\Microsoft\Windows\EDP\ScheduledDef`
- `\Microsoft\Location\MicrosoftUpdaterMachineCore`

### GitHub Indicators

- Attacker account: `0xwilliamortiz` (deleted)
- Compromised developer: `Akagi201` / org `longcipher`
- Fake repo names: `ponytail`, `ponytail-improved`, `andrej-karpathy-skills`, `agents-council`, `ratchet`, `humanizer-cli`, `openclaude-improved`, `FlashKDA`, `yoinks`, `claude-code-skills`

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|-----------|----|-------------|
| Supply Chain Compromise: Compromise Software Supply Chain | T1195.002 | Trojanized GitHub skills/plugins distributed through public repositories and skills.sh |
| DLL Side-Loading | T1574.002 | Malicious libcurl.dll loaded by signed Notepad++ GUP.exe |
| Scheduled Task/Job: Scheduled Task | T1053.005 | Four disguised scheduled tasks for persistence |
| Impair Defenses: Disable or Modify Tools | T1562.001 | Defender exclusion paths added via PowerShell; AMSI patching |
| Abuse Elevation Control Mechanism: Bypass UAC | T1548.002 | UAC bypass for privilege escalation (reported but unconfirmed; specific bypass method not documented in available sources) |
| Command and Scripting Interpreter: PowerShell | T1059.001 | Hidden PowerShell for defense evasion |
| Masquerading: Match Legitimate Name or Location | T1036.005 | RuntimeBroker.exe in ProgramData mimicking System32 binary |
| Modify Registry | T1112 | WinRAR\Libs and EventSystem registry keys |
| Ingress Tool Transfer | T1105 | Downloading additional stealer modules from C2 |
| Credentials from Password Stores | T1555 | Credential and token theft |
| Unsecured Credentials: Credentials in Files | T1552.001 | CI/CD secret exfiltration |
| Application Layer Protocol: Web Protocols | T1071.001 | C2 over TCP 408 with HTTP-like GET /task/ paths |
| Exfiltration Over Web Service | T1567 | CI secrets exfiltrated to Telegram |

---

## Detection & Remediation

### Detection Priorities

1. **Immediate:** Hunt for `RuntimeBroker.exe` in `C:\ProgramData\Windows\Microsoft\` -- this path is never used by the legitimate RuntimeBroker process.
2. **Immediate:** Check for the four MopsStealer scheduled task names on all developer workstations.
3. **High:** Monitor for outbound connections on TCP ports 406 and 408 to the listed C2 infrastructure.
4. **High:** Scan `~/.claude/skills/`, `~/.claude/plugins/`, and repository directories for `libcurl.dll` files adjacent to unsigned or renamed executables.
5. **Medium:** Alert on hidden PowerShell processes adding Defender exclusion paths for `ProgramData` or `$env:TEMP`.

### Remediation

- **If affected:** Reimage the machine from known-good media. Do not attempt manual cleanup.
- **Credential rotation:** From a clean device, rotate all GitHub tokens, SSH keys, CI/CD secrets, and stored credentials.
- **GitHub audit:** Review the Security Log for unexpected commits, workflow additions, or token usage.
- **Repository scanning:** Check all installed coding-agent skills against the known-malicious repository list.
- **Network blocking:** Block the listed C2 domains and IPs at the perimeter.

---

## Detection Rules

### Sigma Rules

#### 1. MopsStealer Defender Exclusion via Hidden PowerShell (Behavioral Supplement)
Detects hidden PowerShell adding Defender exclusion paths characteristic of the TrojanPony loader chain. This is a behavioral pattern that could match other exclusion-abusing malware families.
<!-- audit: compile=pass(sigma convert splunk+logscale), confidence=medium (behavioral supplement, could match other malware families using same evasion technique) -->

- **File:** `rules/sigma/mopsstealer-defender-exclusion.yml`
- **Compile:** PASS (sigma convert --without-pipeline -t splunk, -t log_scale)
- **Confidence:** Medium

#### 2. MopsStealer Scheduled Task Persistence
Detects creation of the four campaign-specific scheduled task names. Note: this rule covers schtasks.exe command-line invocations only; Task Scheduler API/COM registration (Event ID 4698) is not covered by this rule and should be monitored separately.
<!-- audit: compile=pass(sigma convert splunk+logscale), confidence=high (task names are unique campaign IOCs, schtasks.exe only) -->

- **File:** `rules/sigma/mopsstealer-scheduled-tasks.yml`
- **Compile:** PASS (sigma convert --without-pipeline -t splunk, -t log_scale)
- **Confidence:** High

#### 3. MopsStealer RuntimeBroker.exe Drop in ProgramData
Detects file creation of RuntimeBroker.exe in the MopsStealer-specific ProgramData path.
<!-- audit: compile=pass(sigma convert splunk+logscale), confidence=high (path is unique to this campaign) -->

- **File:** `rules/sigma/mopsstealer-runtimebroker-drop.yml`
- **Compile:** PASS (sigma convert --without-pipeline -t splunk, -t log_scale)
- **Confidence:** High

#### 4. MopsStealer Registry Indicator Keys
Detects writes to both WinRAR\Libs AND EventSystem registry keys in the HKCU hive, used by MopsStealer for configuration storage. Requires both selections to match for campaign specificity; individual key writes alone are insufficient.
<!-- audit: compile=pass(sigma convert splunk+logscale), confidence=low (requires both keys to reduce FPs, but registry events may be temporally separated) -->

- **File:** `rules/sigma/mopsstealer-registry-keys.yml`
- **Compile:** PASS (sigma convert --without-pipeline -t splunk, -t log_scale)
- **Confidence:** Low

#### 5. Notepad++ GUP.exe DLL Side-Loading Outside Program Files
Detects execution of the GUP.exe binary (by hash) or its known campaign-specific renamed variants outside Notepad++ directories. Generic developer-tool filenames (setup_tool.exe, build_helper.exe, etc.) have been removed to reduce false positives.
<!-- audit: compile=pass(sigma convert splunk+logscale), confidence=medium (hash-based detection is high, name-based limited to campaign-specific names) -->

- **File:** `rules/sigma/mopsstealer-dll-sideload.yml`
- **Compile:** PASS (sigma convert --without-pipeline -t splunk, -t log_scale)
- **Confidence:** Medium

#### 6. MopsStealer Mutex Creation
Detects creation of the Global\RuntimeBrokerAds mutex. Requires Sysmon Event ID 17/18 (CreateMutex) logging to be enabled.
<!-- audit: compile=pass(sigma convert splunk+logscale), confidence=high (mutex name is unique to MopsStealer, requires Sysmon EID 17/18) -->

- **File:** `rules/sigma/mopsstealer-mutex.yml`
- **Compile:** PASS (sigma convert --without-pipeline -t splunk, -t log_scale)
- **Confidence:** High

### Suricata Rules

#### 7. MopsStealer C2 Network Detection (7 rules, SIDs 2026120102-108)
Detects C2 communication via domain lookups (4 rules), IP connections (2 rules), and task-retrieval URI pattern on TCP/408 (1 rule). The bare TCP/406 port-match rule (SID 2026120101) was removed as behavioral noise without content or destination constraints. SID 2026120102 uses raw content matching instead of HTTP sticky buffers to ensure firing on non-standard port 408 regardless of protocol auto-detection.
<!-- audit: compile=pass(suricata -T), confidence=high (domain/IP IOC-based rules; SID 101 dropped, SID 102 rewritten for raw content match) -->

- **File:** `rules/suricata/mopsstealer-c2.rules`
- **Compile:** PASS (suricata -T -S)
- **Confidence:** High

### YARA Rules

#### 8. MopsStealer_Loader_libcurl_DLL
Detects the malicious libcurl.dll loader based on strings, paths, and behavioral indicators.
<!-- audit: compile=pass(yarac), confidence=high (combination of unique strings and indicators) -->

- **File:** `rules/yara/mopsstealer.yar`
- **Rule:** MopsStealer_Loader_libcurl_DLL
- **Compile:** PASS (yarac)
- **Confidence:** High

#### 9. MopsStealer_Trojan
Detects the MopsStealer stage 2 trojan based on mutex, install path, task names, and C2 domains.
<!-- audit: compile=pass(yarac), confidence=high (unique string combinations) -->

- **File:** `rules/yara/mopsstealer.yar`
- **Rule:** MopsStealer_Trojan
- **Compile:** PASS (yarac)
- **Confidence:** High

**Dropped: MopsStealer_GUP_Renamed** -- Removed because the rule logic is fundamentally broken. The rule used `not $not_gup_name` to detect GUP.exe renaming, but the binary is unmodified (modifying it breaks the digital signature), so the "GUP.exe" wide string is always present in PE version-info resources, making the condition always false. YARA cannot reliably detect file-on-disk renaming; this detection is handled by the Sigma DLL side-loading rule (rule 5) which matches by process hash.

---

## Sources

1. [Hackread: TrojanPony Uses Notepad++ Updater to Deliver MopsStealer](https://hackread.com/trojanpony-notepad-updater-mopsstealer/)
2. [AIR Research Lab: TrojanPony Campaign Analysis](https://air.security/blog-posts/trojanpony)

**Note:** Only 2 primary intelligence sources were identified for this campaign. A third independent source could not be located via web search at time of publication. MITRE ATT&CK framework references ([T1574.002](https://attack.mitre.org/techniques/T1574/002/), [T1195.002](https://attack.mitre.org/techniques/T1195/002/)) are used for technique mapping only and are not counted as intelligence sources.

---

*This report was produced by the Actioner Research Agent and reviewed by the Actioner Critic. All detection rules have been validated for syntactic correctness (Sigma: splunk+logscale convert; Suricata: suricata -T; YARA: yarac). IOCs should be cross-referenced against current threat intelligence feeds before deployment. Rule confidence levels reflect the specificity of the detection logic, not the reliability of the underlying intelligence.*

**Rule Summary:** 15 detection rules total (6 Sigma + 7 Suricata + 2 YARA). 2 rules dropped during review (YARA MopsStealer_GUP_Renamed: broken logic; Suricata SID 2026120101: behavioral noise). Confidence spread: 3 high, 3 medium, 1 low (Sigma); 7 high (Suricata); 2 high (YARA).
