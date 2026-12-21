# CryRaster: Malicious npm Packages Hide CryBound Windows RAT in SVG Image

**Date:** 2026-12-21
**Status:** FINAL
**Slug:** 2026-12-21-npm-svg-rat-supply-chain
**TLP:** CLEAR

---

## Executive Summary

On December 18, 2026, the newly created npm account `lofy0001` published three malicious packages -- `raster-svg`, `raster-decode`, and `raster-run` -- that form a staged supply chain attack dubbed **CryRaster** by researchers at SafeDep. The packages hide an encrypted, Brotli-compressed Windows NSIS installer inside the SVG metadata element of a seemingly benign logo file (`brand.svg`). The installer carries a forged Microsoft Authenticode certificate chain and delivers **CryBound**, a commercial C++ remote access trojan (RAT) sold via Telegram. CryBound steals browser credentials from 11 browsers, Discord accounts (including TOTP secrets), cryptocurrency wallets from 8 wallet applications, and provides full remote surveillance capabilities including screen/webcam/microphone streaming, keylogging, and PowerShell execution. The attack chain features multi-stage encryption, Ed25519-signed C2 communications, V8 bytecode execution via bytenode, and three distinct RAT loading methods including process injection and DLL side-loading. No confirmed victims or downstream dependents have been identified.

---

## Background

**CryBound** is a subscription-based RAT-as-a-service sold via Telegram (`@assygn`) with an operator panel hosted at `artxz[.]lat`. It was previously observed in September 2026 distributed as a fake Minecraft mod in a Java build (documented by researcher Carlos Vinicius Garcia Zanonato). The December 2026 campaign represents a shift to npm supply chain delivery using SVG steganography, a technique that abuses SVG metadata elements to hide large binary payloads inside what scanners treat as an image file.

The three packages form a kit with distinct roles:
- **`raster-svg`** (v1.0.0): Payload carrier containing `assets/brand.svg` with an 86 MB encrypted payload hidden in a metadata element
- **`raster-decode`** (v1.0.0): Decryption module with hardcoded AES-256-GCM key that extracts and validates the Windows PE installer
- **`raster-run`** (v0.0.0-stage only): Launcher held in npm staged publishing, contents never publicly released

The packages contained no install scripts, network calls, or process-launching code in the publicly available versions. The launcher (`raster-run`) remained gated behind npm staged publishing, requiring the maintainer's 2FA approval before code becomes public.

---

## Technical Analysis

### Stage 0: SVG Steganographic Carrier

The file `assets/brand.svg` in `raster-svg` is a 256x256 visible logo of approximately 734 bytes, with an additional approximately 86 MB base64-encoded block embedded in an SVG metadata element:

```xml
<metadata id="raster-payload" data-cipher="aes-256-gcm" data-codec="brotli">
```

The decoded base64 follows a custom container format:
- Magic bytes: `RSVG` (ASCII)
- Version byte: `1`
- Flags byte: bit 0 indicates Brotli compression
- 12-byte IV
- 16-byte GCM authentication tag
- AES-256-GCM ciphertext

The decryption key is hardcoded in `raster-decode/index.js`:
```
35a7f15a14d9b3898a24ae8662f648050e60ed14abf9d8e5eb07b4e6c1e677a5
```

The decoder validates the decrypted output by checking for the `MZ` header and `PE\0\0` signature at the offset stored at `0x3C`, confirming it is a valid Windows executable before writing it to disk.

### Stage 1: Signed NSIS Installer

The decrypted payload is a 64,269,496-byte NSIS 3.04 installer built with electron-builder, with internal metadata claiming to be from "Secure Systems" named "System Update Utility" version 1.4.2. Build timestamps show the installer was compiled at 02:23:28 UTC on December 18, approximately 90 minutes before the first package upload.

The installer and its contents carry a **forged Authenticode certificate chain**:
- **Leaf certificate:** CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, ST=Washington, C=US
- **Issuer:** CN=DigiCert Assured ID CA-1
- **Serial:** 29556236716037254412971573241419011169
- Both leaf and intermediate certificates were created within the same second on December 7, 2026 at 02:39:21 GMT

Windows does not trust this chain, but tools that check only the signer name string would be deceived.

The installer deploys an Electron application containing:
- `app-64.7z`: compressed Electron app bundle
- `app.asar`: Electron archive (name `assets`, version 1.4.2, dependencies `bytenode ^1.5.7` and `koffi ^3.0.2`)
- `lib/app.js`: 393 KB obfuscated loader (JS-Confuser style with base91 encoding and 32 alphabets)
- `lib/cry.bin`: 370 KB encrypted second stage (entropy 8.0 bits/byte)

### Stage 1 Loader: Anti-Analysis

The obfuscated `app.js` loader performs extensive environment checks before proceeding:

1. Calls `app.disableHardwareAcceleration()` from Electron
2. Requires `process.versions.electron` (will not run in plain Node.js)
3. Exits if total system memory is below 4 GiB
4. Builds `hostname|username` in lowercase and exits if it contains any of 13 sandbox-related terms: `sandbox`, `malware`, `virus`, `sample`, `analys`, `vmware`, `vbox`, `qemu`, `lab-`, `honeypot`, `cuckoo`, `any.run`, `joebox`
5. Performs a self-integrity check by hashing its own file (minus the last 64 characters) and comparing to the SHA-256 stored on its last line
6. Validates the integrity of `bytenode` via `require.resolve`

### Stage 1 Loader: Key Exchange Protocol

The loader contacts the key server at `hxxps://breakingxz[.]lat/xd` using a two-step Ed25519-signed protocol:

**Step 1 (Challenge):**
- `POST /xd` with header `x-action: challenge`
- Body: victim hash (`h`), timestamp (`ts`), 120-character build secret (`enc`), 16 random bytes (`n`), app.js hash (`ah`), HMAC-SHA256 signature (`sig`)
- Response: challenge, wrapped session key, build ID, base URL, Ed25519 signature

**Step 2 (Key Exchange):**
- `POST /xd` with header `x-action: keys`
- Body: HMAC proof of session key
- Response: wrapped content key (`kw`), MAC (verified with `crypto.timingSafeEqual`), Ed25519 signature
- Key derivation: `crypto.hkdfSync` (SHA-256), input is `enc`, info string includes victim hash `h`

The 32-byte derived key decrypts `kw` with AES-256-GCM to obtain the content key for `cry.bin`.

**Attacker Ed25519 public key (SPKI DER, hex):**
```
302a300506032b657003210010207a055e08156f49594e62881c12d98e8eef40c5a1cd526df3ebd4edec7085
```

### Stage 2: V8 Bytecode Injector

The `cry.bin` container uses a custom format:
- Offset `0x00`: 64-byte Ed25519 signature
- Offset `0x40`: Magic `CBE2`, followed by length-prefixed fields
- Header includes build ID `5550e0862b85a329c07a7011506aa2bf46fb7bf641f68ac66b971ff92a458c97`, target `win32`, runtime `electron`
- Followed by 12-byte nonce, 16-byte GCM tag, and ciphertext

The decrypted plaintext is Brotli-compressed V8 bytecode (compiled for V8 12.0 / Electron 28.3.3) executed via bytenode. It is never written to disk and the buffer is zeroed after use.

The injector binds 36 Windows API functions via `koffi`, including `VirtualAllocEx`, `WriteProcessMemory`, `QueueUserAPC`, `NtCreateThreadEx`, `NtCreateSection`, `NtMapViewOfSection`, and `CreateProcessW`.

**Execution steps:**
1. Writes encrypted identity file to `%APPDATA%\Microsoft\Crypto\Keys\xd.txt`
2. Builds host ID from `MachineGuid`, hostname, and username
3. Checks in via `POST /in/checkin` to `breakingxz[.]lat` with headers `X-Key-Id`, `X-Machine`, `X-Sig`, `X-Ts`
4. Downloads RAT via `GET /in/blob?tier=basic` with signed token (nonce prevents replay)
5. Loads the RAT by one of three methods:
   - **Process injection** into `notepad.exe`
   - **DLL side-loading** via fake `advapi32.dll` for `C:\Windows\System32\mpnotify.exe` using `explorer.exe` as source
   - **Manual mapping** into own process
6. Reports each step via `POST /xd` with header `x-action: boot-log`

**DLL side-loading drop layout:**
- `%LOCALAPPDATA%\Microsoft\Windows\Caches\advapi32.dll` (the RAT, forwarding all 882 exports)
- `%LOCALAPPDATA%\Microsoft\Windows\Caches\advapi32_orig.dll` (copy of real DLL)

### Stage 3: CryBound RAT (`cry_advanced.dll`)

The final payload is a 4,030,464-byte C++ DLL served with header `x-blob-tier: advanced`. It forwards all 882 `advapi32.dll` exports to `advapi32_orig.dll` to keep the host process functional. String obfuscation uses XOR-encoded stack strings (SafeDep decoded 2,465 strings with an emulator). Log text is in Portuguese.

**Persistence mechanisms:**
- Registry Run key: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SecurityHealthSystray`
- Logon script: `HKCU\Environment\UserInitMprLogonScript`

**Named objects:**
- Mutex: `Global\RuntimeHostWorker_Mutex`
- Named pipes: `\\.\pipe\cry_inject_`, `\\.\pipe\cvh_`

**Anti-analysis (from decoded strings):**
- 660 sandbox hardware IDs, usernames, and hostnames
- Debugger and VM detection
- Loads a clean copy of `ntdll` to bypass user-mode hooks

**Data theft capabilities (38 remote commands):**
- **Browsers (11):** Chrome, Chrome Beta, Chrome Canary, Edge, Brave, Opera, Opera GX, Vivaldi, Chromium, Firefox, Zen -- passwords, cookies, autofill, Chrome app-bound key
- **Discord:** token theft; injects into Discord client to capture logins, password changes, TOTP secrets, and backup codes
- **Cryptocurrency wallets (8):** Bitcoin Core, Electrum, Exodus, Ethereum, Monero, Atomic, Ledger Live, Trezor Suite. Patches Exodus with a script from `/xc`
- **Gaming/social:** Minecraft, Roblox, TikTok, Spotify
- **Surveillance:** screen, webcam, microphone streaming (hides own windows from screen recorders); keylogging; screenshots
- **Remote control:** mouse/keyboard control, PowerShell execution, process list/kill, folder listing, file download
- **Clipboard:** `CLIPPER` module for clipboard content replacement
- **Network proxy:** relays connections through victim (`/proxy/ws`, User-Agent `CryTunnel/1.0`)
- **Deception:** fake blue screen, fake update, fake encryption screen, fake Brazilian PIX payment screen
- **System control:** lock/restart/shutdown, freeze mouse/keyboard, play sound/speech

**C2 protocol:**
- Registration: `POST /c2/register/` on `artxz[.]lat`
- Heartbeat: every 8 seconds
- Command polling: `GET /c2/commands/` every 750 ms
- Result reporting: `POST /c2/command/result`
- Data exfiltration: `POST /c2/sender/` on `breakingxz[.]lat` (HMAC-SHA256 signed)
- Capabilities query: `/c2/capabilities` on `breakingxz[.]lat`
- WebSockets: `wss[:]//artxz[.]lat/screenviewer/ws`, `wss[:]//artxz[.]lat/proxy/ws`
- Header: `X-Agent: native-cpp`

**Licence-gated features:** the operator panel enables/disables features per licence. Example log: `InjectDiscord desativado pelo painel` ("InjectDiscord disabled by the panel"). Licence strings begin with `CRYBOUND-`.

---

## Indicators of Compromise

### Malicious npm Packages

| Package | Version | Role |
|---------|---------|------|
| `raster-svg` | 1.0.0 | Payload carrier |
| `raster-decode` | 1.0.0 | Decryption module |
| `raster-run` | 0.0.0-stage | Launcher (staged) |

**Publisher account:** `lofy0001`

### File Hashes (SHA-256)

| Artifact | SHA-256 |
|----------|---------|
| `brand.svg` | `1ec69ff66addfeea9f59e602e8bd16c90175505996e52e7feebbef9239c5bf82` |
| `raster-decode/index.js` | `8c98e2473b551bd169d9348818c84375415d0373352b7baf549e31fe7201abd8` |
| Decrypted NSIS installer | `2d453e6bb605a42dd8e96265b57b20033a08f623ae81a0c1ccab0dd973e91b2f` |
| `app-64.7z` | `5713f05de876d75384eb51c41dfbecaa65725582d89d96e8b878ecb5f8194227` |
| `app.asar` | `f796f77d41fe7c2f07e6fcc1ffedd492870733c803ece66b16dfb59bc8113de6` |
| `lib/app.js` (loader) | `08028c9f9b93be24124569b325d4c63aa22f49b0e1fd4eecbdab57c012874d66` |
| `lib/cry.bin` (stage 2 container) | `9ad082d9e788f6d7870c72f45e64b789a0e44423927ee6a7a04838bc06fec13d` |
| `assets.exe` | `89c82948859923d17747ff8f6104dfb6add4596995ff6882d403d46f6a7648c9` |
| `elevate.exe` | `260d30a876963024d3a0a481b354ca6d9dac002515dbefed5087160111d39153` |
| Stage 2 plaintext (Brotli) | `b281406876c7d90d97b6ee19ba812d7a7a6f184207ff50b26ee8ca0e5173c4c1` |
| Stage 2 V8 code cache | `27c9fbf820ef5ce042eea3d5a06c7ec63b3a92b93b4762a71f84f599788680a2` |
| `cry_advanced.dll` (RAT) | `2d0f3b843af70d8a8e9a52bd6fbc98c25d7a4130702d04974ea85fc501c98dcb` |

### Network Indicators (Defanged)

| Indicator | Role |
|-----------|------|
| `breakingxz[.]lat` | Key server, check-in, payload download, data exfiltration |
| `artxz[.]lat` | RAT C2, live streams, proxy relay, operator panel |
| `hxxps://breakingxz[.]lat/xd` | Key exchange endpoint |
| `hxxps://breakingxz[.]lat/in/checkin` | Stage 2 check-in |
| `hxxps://breakingxz[.]lat/in/blob` | RAT download |
| `hxxps://breakingxz[.]lat/c2/sender/` | Stolen data upload |
| `hxxps://breakingxz[.]lat/c2/capabilities` | Capabilities query |
| `hxxps://breakingxz[.]lat/xc` | Exodus wallet patch |
| `hxxps://artxz[.]lat/c2/register/` | RAT registration |
| `hxxps://artxz[.]lat/c2/commands/` | Command polling |
| `hxxps://artxz[.]lat/c2/command/result` | Command results |
| `wss[:]//artxz[.]lat/screenviewer/ws` | Screen streaming |
| `wss[:]//artxz[.]lat/proxy/ws` | Network proxy relay |

### HTTP Headers and User-Agents

| Header/UA | Context |
|-----------|---------|
| `x-action: challenge` | Key exchange step 1 |
| `x-action: keys` | Key exchange step 2 |
| `x-action: boot-log` | RAT loading report |
| `X-Key-Id` | Stage 2 check-in |
| `X-Machine` | Stage 2 check-in |
| `X-Sig` | Stage 2 check-in |
| `X-Ts` | Stage 2 check-in |
| `X-Agent: native-cpp` | RAT C2 communication |
| `User-Agent: CryTunnel/1.0` | Proxy relay |

### Host Artifacts

| Artifact | Path/Value |
|----------|------------|
| Identity file | `%APPDATA%\Microsoft\Crypto\Keys\xd.txt` |
| Fake advapi32 DLL | `%LOCALAPPDATA%\Microsoft\Windows\Caches\advapi32.dll` |
| Original advapi32 copy | `%LOCALAPPDATA%\Microsoft\Windows\Caches\advapi32_orig.dll` |
| Registry Run key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SecurityHealthSystray` |
| Logon script | `HKCU\Environment\UserInitMprLogonScript` |
| Mutex | `Global\RuntimeHostWorker_Mutex` |
| Named pipe | `\\.\pipe\cry_inject_` |
| Named pipe | `\\.\pipe\cvh_` |

### Cryptographic Material

| Item | Value |
|------|-------|
| SVG AES-256-GCM key | `35a7f15a14d9b3898a24ae8662f648050e60ed14abf9d8e5eb07b4e6c1e677a5` |
| Build secret (`enc`) | `Vn4z+dg4Yg020daugFVvDapkVHCDE17k2Y7qFwUrPpjBTOQLyGcGKjiLBkjWDxHbRYagoaqHbdQncPpZNw9mfummYUXhvU/6YQ9/+Y1Cnlx3gm76uJJfhks+mxY=` |
| Ed25519 public key (SPKI DER hex) | `302a300506032b657003210010207a055e08156f49594e62881c12d98e8eef40c5a1cd526df3ebd4edec7085` |
| cry.bin build ID | `5550e0862b85a329c07a7011506aa2bf46fb7bf641f68ac66b971ff92a458c97` |
| Forged cert serial | `29556236716037254412971573241419011169` |

### Historical Infrastructure (No Longer Active)

| Domain | Role | Status |
|--------|------|--------|
| `crybound[.]pw` | Earlier CryBound panel (Sep 2026) | No longer resolves |
| `crycry[.]lat` | Earlier CryBound panel | Serves unrelated site |
| `t[.]me/assygn` | CryBound Telegram sales contact | Active |

---

## MITRE ATT&CK Mapping

| Technique | ID | Evidence |
|-----------|----|----------|
| Compromise Software Supply Chain | T1195.002 | Malicious npm packages |
| Embedded Payloads | T1027.009 | Encrypted installer in SVG metadata |
| Obfuscated Files or Information | T1027 | JS-Confuser loader, XOR stack strings |
| Deobfuscate/Decode Files | T1140 | AES-256-GCM and Brotli decoding chain |
| Subvert Trust Controls: Code Signing | T1553.002 | Forged Microsoft certificate chain |
| Masquerading: Match Legitimate Name | T1036.005 | "System Update Utility," fake advapi32.dll |
| Virtualization/Sandbox Evasion: System Checks | T1497.001 | Host/username checks, memory check, 660 sandbox IDs |
| Debugger Evasion | T1622 | Debugger checks in RAT |
| Process Injection | T1055 | Notepad injection, APC, section mapping |
| Hijack Execution Flow: DLL Side-Loading | T1574.002 | Fake advapi32.dll beside mpnotify.exe |
| Native API | T1106 | Direct Windows API calls via koffi |
| Command and Scripting Interpreter: JavaScript | T1059.007 | Electron/bytenode loader |
| Command and Scripting Interpreter: PowerShell | T1059.001 | PowerShell remote execution |
| Boot or Logon Autostart Execution: Registry Run Keys | T1547.001 | SecurityHealthSystray Run key |
| Boot or Logon Initialization Scripts: Logon Script | T1037.001 | UserInitMprLogonScript |
| Credentials from Password Stores: Credentials from Web Browsers | T1555.003 | 11 browsers targeted |
| Steal Web Session Cookie | T1539 | Browser cookies |
| Steal Application Access Token | T1528 | Discord tokens |
| Data from Local System | T1005 | Cryptocurrency wallet data |
| Input Capture: Keylogging | T1056.001 | Keylogger |
| Screen Capture | T1113 | Live screen streaming |
| Video Capture | T1125 | Webcam streaming |
| Audio Capture | T1123 | Microphone streaming |
| Clipboard Data | T1115 | CLIPPER module |
| System Information Discovery | T1082 | Host profiling |
| Process Discovery | T1057 | Process list |
| Ingress Tool Transfer | T1105 | RAT download from /in/blob |
| Application Layer Protocol: Web Protocols | T1071.001 | HTTPS and WebSocket C2 |
| Encrypted Channel | T1573 | AES-GCM, HMAC-signed requests |
| Proxy | T1090 | /proxy/ws relay, CryTunnel UA |
| Exfiltration Over C2 Channel | T1041 | /c2/sender/ uploads |

---

## Detection and Remediation

### Detection Opportunities

**Supply chain / package-level:**
- Audit `package.json`, `package-lock.json`, and `node_modules` for `raster-svg`, `raster-decode`, or `raster-run`
- Flag SVG files over 500 KB in `node_modules` directories
- Scan for SVG files containing `<metadata>` elements with long base64 strings or the `id="raster-payload"` marker

**Network-level:**
- Block or alert on DNS resolution or traffic to `breakingxz[.]lat` and `artxz[.]lat`
- Detect HTTP requests with `x-action: challenge` or `x-action: keys` headers to `/xd` paths
- Detect `User-Agent: CryTunnel/1.0` or `X-Agent: native-cpp` headers
- Monitor for WebSocket connections to `/screenviewer/ws` or `/proxy/ws`

**Host-level (Windows):**
- Monitor for creation of `%APPDATA%\Microsoft\Crypto\Keys\xd.txt`
- Detect `advapi32.dll` or `advapi32_orig.dll` in `%LOCALAPPDATA%\Microsoft\Windows\Caches\`
- Alert on `SecurityHealthSystray` registry Run key where the value does not point to `C:\Windows\System32\SecurityHealthSystray.exe`
- Alert on `HKCU\Environment\UserInitMprLogonScript` creation
- Detect named pipes `cry_inject_` and `cvh_`
- Monitor for `Global\RuntimeHostWorker_Mutex` mutex creation
- Detect `notepad.exe` spawned with injected code or unusual memory allocations
- Monitor for `mpnotify.exe` loading a non-system `advapi32.dll`

### Remediation

1. **Search** dependency manifests, lockfiles, build caches, and `node_modules` for `raster-svg`, `raster-decode`, or `raster-run`. Remove any copies.
2. **Determine** whether the decoder produced an installer or if the installer/launcher executed.
3. **If the installer or launcher ran**, treat the Windows host as compromised:
   - Isolate the host immediately
   - From a **clean device**: reset all browser-saved passwords, revoke active sessions
   - Re-enroll Discord 2FA with new backup codes, change Discord password
   - Move cryptocurrency to new wallets generated on a clean device
   - Reset credentials for Minecraft, Roblox, TikTok, and Spotify accounts
4. **Block** `breakingxz[.]lat` and `artxz[.]lat` at DNS and proxy level
5. **Hunt** for the host artifacts listed above across the environment

---

## Detection Rules

### Sigma (4 rules)

**File:** `rules/sigma/2026-12-21-npm-svg-rat-supply-chain.yml`

<!-- revision: Sigma 1 downgraded to Medium (added legit-path filter, removed logon-script arm); Sigma 3 renamed (mutex not detected by this rule); Sigma 4 upgraded to High (removed non-standard cs-header arm, UA-only is campaign-unique) -->

| Rule Title | Compile Status | Confidence |
|------------|---------------|------------|
| CryRaster - CryBound RAT Persistence via SecurityHealthSystray Run Key | PASS (splunk + log_scale) | Medium |
| CryRaster - CryBound RAT Host Artifacts File Creation | PASS (splunk + log_scale) | High |
| CryRaster - CryBound RAT Named Pipe Creation | PASS (splunk + log_scale) | High |
| CryRaster - CryBound RAT C2 Communication via HTTP Headers | PASS (splunk + log_scale) | High |

### YARA (5 rules)

**File:** `rules/yara/2026-12-21-npm-svg-rat-supply-chain.yar`

| Rule Name | Compile Status | Confidence |
|-----------|---------------|------------|
| CryRaster_SVG_Payload_Carrier | PASS (yarac) | High |
| CryRaster_Decoder_Module | PASS (yarac) | High |
| CryBound_RAT_DLL | PASS (yarac) | High |
| CryBound_CryBin_Container | PASS (yarac) | High |
| CryRaster_NSIS_Installer | PASS (yarac) | Medium |

### Snort (7 rules)

**File:** `rules/snort/2026-12-21-npm-svg-rat-supply-chain.rules`

| Rule (SID) | Compile Status | Confidence |
|------------|---------------|------------|
| 2100001 - CryBound RAT C2 Check-in - x-action challenge | PASS (snort -T) | High |
| 2100002 - CryBound RAT C2 Key Exchange - x-action keys | PASS (snort -T) | High |
| 2100003 - CryBound RAT CryTunnel User-Agent | PASS (snort -T) | High |
| 2100004 - CryBound RAT X-Agent native-cpp | PASS (snort -T) | High |
| 2100005 - CryBound RAT C2 Registration Path | PASS (snort -T) | High |
| 2100006 - CryBound RAT C2 Command Polling Path | PASS (snort -T) | High |
| 2100007 - CryBound RAT Stolen Data Upload Path | PASS (snort -T) | Medium |

### Suricata (8 rules)

**File:** `rules/suricata/2026-12-21-npm-svg-rat-supply-chain.rules`

| Rule (SID) | Compile Status | Confidence |
|------------|---------------|------------|
| 2200001 - CryBound RAT Key Server Challenge | PASS (suricata -T) | High |
| 2200002 - CryBound RAT Key Exchange | PASS (suricata -T) | High |
| 2200003 - CryBound RAT CryTunnel UA | PASS (suricata -T) | High |
| 2200004 - CryBound RAT X-Agent native-cpp | PASS (suricata -T) | High |
| 2200005 - CryBound RAT C2 Registration | PASS (suricata -T) | High |
| 2200006 - CryBound RAT C2 Command Polling | PASS (suricata -T) | High |
| 2200007 - CryBound RAT Data Exfiltration | PASS (suricata -T) | Medium |
| 2200008 - CryBound RAT Payload Download | PASS (suricata -T) | High |

---

## Sources

- [SafeDep - CryRaster: A Four-Stage npm Attack That Drops a Windows RAT](https://safedep.io/blog/raster-svg-npm-svg-dropper) (original research)
- [GBHackers - Hackers Conceal Windows RAT in npm SVG Image](https://gbhackers.com/malicious-npm-svg-image/)
- [CyberSecurityNews - Malicious npm Packages Hide CryBound RAT in SVG File](https://cybersecuritynews.com/crybound-rat/)
- [CyberPress - Hackers Hide Password-Stealing Malware Inside SVG Images in npm Packages](https://cyberpress.org/npm-svgs-conceal-password-stealer/)
- [The Daily Tech Feed - CryBound RAT Disguised in npm Packages via SVG Logo Attack](https://thedailytechfeed.com/crybound-rat-disguised-in-npm-packages-via-svg-logo-attack/)
- [ThreadLinqs Intel - CryRaster Threat Intelligence Report](https://intel.threadlinqs.com/threat/TL-2026-8861)
