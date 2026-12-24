# Technical Analysis Report: DarkSword/Coruna iOS Exploit Chain Watering Hole Campaign (2026-12-24)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-24
Version: 0.1 (DRAFT)

## Executive Summary

A sophisticated watering hole campaign attributed to UNC6353 (suspected Russian espionage) has been observed leveraging two iOS exploit kits -- DarkSword and Coruna -- to compromise iPhones visiting at least nine legitimate news websites across at least eight countries (UAE, Lebanon, Ukraine, Turkey, Argentina, Venezuela, Nigeria, Georgia). The DarkSword kit targets iOS 18.1.1 through 18.7.2 using a chain of six zero-day and n-day vulnerabilities (CVE-2025-31277, CVE-2025-43529, CVE-2026-20700, CVE-2025-14174, CVE-2025-43510, CVE-2025-43520) spanning Safari WebContent JIT bugs, a dyld PAC bypass, an ANGLE sandbox escape, and kernel privilege escalation via AppleM2ScalerCSCDriver. The older Coruna kit covers iOS 13 through 17.2.1. Exploitation is fully automatic: compromised CDN JavaScript on the news sites loads a hidden iframe from attacker-controlled infrastructure at static[.]cdncounter[.]net (hosted in Estonia), which delivers staged exploit payloads. Post-exploitation steals iCloud Keychain credentials, WiFi passwords, Messages databases, and cryptocurrency wallet data, exfiltrating to sqwas[.]shapelie[.]com on non-standard ports 8881 (HTTPS) and 8882 (HTTP). The campaign was first observed on November 28, 2026, with the khaleejtimes[.]com watering hole active through December 10, 2026.

## Background

### DarkSword and Coruna Exploit Kits

DarkSword is a modular iOS browser exploit kit designed for use in strategic web compromise (watering hole) operations. It chains multiple Safari WebContent, sandbox escape, and kernel vulnerabilities to achieve full device compromise from a single page visit. The kit is version-aware, serving different exploit modules based on the target iOS version (18.1.1 through 18.7.2). Coruna is an older kit attributed to the same actor cluster (UNC6353), covering iOS versions 13 through 17.2.1. Together, the two kits provide near-complete iOS version coverage.

### UNC6353

UNC6353 is a threat cluster tracked by Google Threat Intelligence, suspected to be associated with Russian state-sponsored espionage operations. The group has previously deployed the Coruna exploit kit in similar watering hole campaigns and is assessed to focus on intelligence collection from populations of interest via mobile device exploitation.

### Watering Hole Delivery Model

Rather than targeting individual victims via phishing, the campaign compromises high-traffic news websites to passively intercept all iOS visitors. This approach maximizes collection volume while minimizing direct interaction with targets. The compromised sites span multiple countries and languages, suggesting either broad targeting or interest in diaspora populations consuming foreign-language news.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| ~2026-11-28 | Earliest observed compromise: khaleejtimes[.]com CDN JavaScript modified to include hidden iframe |
| 2026-11-28 to 2026-12-10 | Active exploitation window for khaleejtimes[.]com (37 CDN JS files carried hidden iframe) |
| 2026-12 (exact dates vary) | Additional watering holes observed: sabis[.]net, novosti[.]dn[.]ua, 7aac[.]gov[.]ua, plus unnamed sites in Turkey, Argentina, Venezuela, Nigeria, Georgia |
| 2026-12-10 | khaleejtimes[.]com watering hole deactivated or remediated |
| 2026-12-24 | Public reporting by iVerify, Google TAG, and The Hacker News |

## Root Cause: Multiple iOS Zero-Day and N-Day Vulnerabilities

The exploit chain leverages six distinct vulnerabilities to progress from initial Safari WebContent code execution to full kernel-level device compromise:

1. **CVE-2025-31277** -- Safari WebContent JIT RegExp vulnerability enabling initial code execution in the renderer process
2. **CVE-2025-43529** -- Safari WebContent JIT use-after-free providing an alternative RCE path
3. **CVE-2026-20700** -- TPRO/PAC bypass in dyld, defeating pointer authentication codes
4. **CVE-2025-14174** -- ANGLE out-of-bounds write enabling sandbox escape from the WebContent process
5. **CVE-2025-43510** -- Kernel copy-on-write race condition via AppleM2ScalerCSCDriver
6. **CVE-2025-43520** -- Kernel privilege escalation achieving root/kernel execution

## Technical Analysis of the Attack Chain

### 1. Delivery Chain (Watering Hole Injection)

The initial compromise modifies legitimate CDN-hosted JavaScript files on targeted news websites. On khaleejtimes[.]com, 37 separate CDN JavaScript files were modified to inject a loader. The delivery chain proceeds as follows:

**Stage 1 -- Injected Loader:**
The compromised JS files load a remote script from the exploit server:
```
hxxps://static[.]cdncounter[.]net/widgets.js?uhfiu27fajf2948fjfefaa42
```

**Stage 2 -- Widget Script:**
The loader fetches a second script that creates a hidden 1-pixel iframe with restricted sandbox attributes:
```
hxxps://static[.]cdncounter[.]net/widget.js
```
The iframe uses `allow-scripts allow-same-origin` sandbox attributes.

**Stage 3 -- Exploit Landing Page:**
The iframe loads the main exploit orchestration page:
```
hxxps://static[.]cdncounter[.]net/assets/index.html
```

The exploit server at static[.]cdncounter[.]net is hosted in Estonia. The domain and URL structure are designed to resemble legitimate CDN analytics widgets.

### 2. Exploit Chain (iOS 18.x -- DarkSword)

The exploit chain is modular, with version-specific modules served based on the target iOS version.

**Remote Code Execution (WebContent Process):**
- `/assets/rce_loader.js` -- Orchestrator that fingerprints the iOS version and loads the appropriate RCE module
- `/rce_worker_18.6.js` -- RCE worker for iOS 18.6.x
- `/rce_module_18.6.js` -- RCE module for iOS 18.6.x
- `/rce_worker_18.4.js` -- RCE worker for iOS 18.4.x
- `/rce_module.js` -- Generic RCE module

The RCE stage exploits CVE-2025-31277 (JIT RegExp) or CVE-2025-43529 (JIT UAF) to achieve code execution within the Safari WebContent sandbox. The JavaScript contains the function `the_oob_object` which is involved in heap manipulation for the use-after-free trigger.

**Sandbox Escape:**
- `/sbx0_main_18.4.js` -- Primary sandbox escape module (iOS 18.4)
- `/sbx1_main.js` -- Secondary sandbox escape module

The sandbox escape leverages CVE-2025-14174 (ANGLE OOB write) to break out of the WebContent process sandbox. CVE-2026-20700 (TPRO/PAC bypass in dyld) is used to defeat pointer authentication, enabling reliable control flow hijacking.

**Kernel Privilege Escalation:**
- `/pe_main.js` -- Kernel exploit module

The kernel stage chains CVE-2025-43510 (COW race in AppleM2ScalerCSCDriver) and CVE-2025-43520 (kernel privilege escalation). JavaScript functions `MigFilterBypass`, `kdump`, and `early_kread64` implement the kernel read primitive and Mach IPC filter bypass. The `start()` function initiates the kernel exploitation sequence.

### 3. Payload: Data Theft

Post-exploitation steals the following data categories from the compromised device:

**iCloud Keychain & Credentials:**
- `/private/var/Keychains/keychain_dump.txt` (and 6 additional keychain-related paths)
- `/private/var/tmp/keychain-2.db`
- `/private/var/tmp/persona.kb`
- `/private/var/tmp/usersession.kb`

**WiFi Passwords:**
- `/private/var/tmp/wifi_passwords.txt`
- `/private/var/tmp/wifi_passwords_securityd.txt`

**iCloud Data:**
- `/private/var/tmp/icloud_dump/` (directory containing iCloud-synced data)

**Messages & Crypto Wallets:**
- Messages databases and cryptocurrency wallet data (specific paths not publicly disclosed)

The payload is tagged with identifiers visible in iOS Unified Logs:
- `DarkSword-WIFI-DUMP` -- WiFi credential harvesting module
- `DarkSword-WIFI-DUMP-SECURITYD` -- Security daemon credential extraction
- `MAIN` -- Primary payload orchestrator

### 4. Command and Control / Exfiltration

**Exfiltration Server:** sqwas[.]shapelie[.]com
- Port 8882: HTTP exfiltration
- Port 8881: HTTPS exfiltration
- Exfiltration path: `/stats`

**Session Management:**
- Session key `uid` set to `'1'`

**Network Hooks:**
- `beacon-shim.js` hooks the browser's `fetch()` and `XMLHttpRequest` APIs to intercept and redirect network traffic for covert data exfiltration

### 5. Anti-Forensics and Evasion

- **Hidden iframe:** The exploit is delivered via a 1-pixel invisible iframe with sandbox restrictions, invisible to the user
- **CDN mimicry:** The exploit domain `static[.]cdncounter[.]net` and URL path `/widgets.js` are designed to blend with legitimate analytics and CDN traffic
- **Version-specific modules:** Different exploit modules are served per iOS version, reducing crash-related detection
- **Non-standard ports:** Exfiltration uses ports 8881/8882 rather than standard HTTP/HTTPS ports
- **Keyword obfuscation:** Internal markers use terms like "weifile" and "/channel/" in web templates
- **Logging to mediaplaybackd:** Exploit chain logs are written via `mediaplaybackd` process, an unusual choice that may evade monitoring focused on WebContent or kernel processes

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs use defanged notation to prevent accidental resolution:
> - URLs: `hxxps://` or `hxxp://`
> - Domains: `[.]` replacing dots
> - IP addresses: `[.]` replacing dots

### Network Indicators

| Type | Indicator | Context |
|------|-----------|---------|
| Domain | static[.]cdncounter[.]net | Exploit delivery server (Estonia) |
| Domain | sqwas[.]shapelie[.]com | Data exfiltration server |
| URL | hxxps://static[.]cdncounter[.]net/widgets.js?uhfiu27fajf2948fjfefaa42 | Initial loader |
| URL | hxxps://static[.]cdncounter[.]net/widget.js | Hidden iframe creator |
| URL | hxxps://static[.]cdncounter[.]net/assets/index.html | Exploit landing page |
| URL | hxxps://static[.]cdncounter[.]net/assets/rce_loader.js | RCE orchestrator |
| URL | hxxps://static[.]cdncounter[.]net/rce_worker_18.6.js | iOS 18.6 RCE worker |
| URL | hxxps://static[.]cdncounter[.]net/rce_module_18.6.js | iOS 18.6 RCE module |
| URL | hxxps://static[.]cdncounter[.]net/rce_worker_18.4.js | iOS 18.4 RCE worker |
| URL | hxxps://static[.]cdncounter[.]net/rce_module.js | Generic RCE module |
| URL | hxxps://static[.]cdncounter[.]net/sbx0_main_18.4.js | Sandbox escape (18.4) |
| URL | hxxps://static[.]cdncounter[.]net/sbx1_main.js | Sandbox escape alt |
| URL | hxxps://static[.]cdncounter[.]net/pe_main.js | Kernel PE module |
| Port | 8882 | HTTP exfiltration port |
| Port | 8881 | HTTPS exfiltration port |
| URL Path | /stats | Exfiltration endpoint |

### Compromised Watering Hole Sites

| Domain | Country | Notes |
|--------|---------|-------|
| khaleejtimes[.]com | UAE | 37 CDN JS files modified, Nov 28 - Dec 10, 2026 |
| sabis[.]net | Lebanon/Regional | Education network |
| novosti[.]dn[.]ua | Ukraine | Donetsk news outlet |
| 7aac[.]gov[.]ua | Ukraine | Government site |
| (unnamed) | Turkey | - |
| (unnamed) | Argentina | - |
| (unnamed) | Venezuela | - |
| (unnamed) | Nigeria | - |
| (unnamed) | Georgia | - |

### Host-Based Indicators (iOS)

| Type | Indicator | Context |
|------|-----------|---------|
| File Path | /private/var/Keychains/keychain_dump.txt | Keychain dump artifact |
| File Path | /private/var/tmp/keychain-2.db | Copied keychain database |
| File Path | /private/var/tmp/persona.kb | Copied persona keychain |
| File Path | /private/var/tmp/usersession.kb | Copied user session keychain |
| File Path | /private/var/tmp/wifi_passwords.txt | WiFi password dump |
| File Path | /private/var/tmp/wifi_passwords_securityd.txt | Securityd WiFi dump |
| File Path | /private/var/tmp/icloud_dump/ | iCloud data staging |

### Unified Log Indicators (HIGH Confidence)

The following strings in iOS Unified Logs from the `mediaplaybackd` process are strong indicators of DarkSword exploitation:

| Log Tag | Description |
|---------|-------------|
| `[+] Running on non-A18 Devices` | Device fingerprinting |
| `[+] read_fd` | File descriptor setup |
| `[+] write_fd` | File descriptor setup |
| `[+] pc_object` | PAC object manipulation |
| `[+] target corrupted` | Exploitation success marker |
| `[CHAIN]` | Exploit chain orchestration |
| `[MAIN]` | Main payload execution |
| `[DRIVER-NEWTHREAD]` | Driver thread creation |
| `[MIG_FILTER_BYPASS]` | Mach IPC filter bypass |
| `[OFFSETS]` | Offset calculation |
| `[TASKROP]` | Task ROP chain |
| `[TASK]` | Task manipulation |
| `[DarkSword-WIFI-DUMP]` | WiFi credential theft |
| `[DarkSword-WIFI-DUMP-SECURITYD]` | Securityd credential theft |

### JavaScript Code Indicators

| Type | Indicator | Context |
|------|-----------|---------|
| String | `DarkSword-WIFI-DUMP` | WiFi dump tag |
| String | `DarkSword-WIFI-DUMP-SECURITYD` | Securityd dump tag |
| Function | `MigFilterBypass` | Mach IPC filter bypass |
| Function | `the_oob_object` | Heap exploit primitive |
| Function | `early_kread64` | Kernel read primitive |
| Function | `kdump` | Kernel data dump |
| Function | `start()` | Exploitation entry point |
| Keyword | `weifile` | Web template indicator |
| Keyword | `/channel/` | Web template indicator |
| File | `beacon-shim.js` | Network hook script |

## MITRE ATT&CK Mapping

| Technique ID | Technique Name | Campaign Usage |
|-------------|----------------|----------------|
| T1189 | Drive-By Compromise | Watering hole via compromised news sites |
| T1203 | Exploitation for Client Execution | Safari WebContent JIT exploitation (CVE-2025-31277, CVE-2025-43529) |
| T1211 | Exploitation for Defense Evasion | PAC bypass via dyld (CVE-2026-20700) |
| T1068 | Exploitation for Privilege Escalation | Kernel COW + PE (CVE-2025-43510, CVE-2025-43520) |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Exploit chain delivered as JavaScript modules |
| T1555 | Credentials from Password Stores | iCloud Keychain and keychain database theft |
| T1555.001 | Credentials from Password Stores: Keychain | iOS keychain extraction |
| T1005 | Data from Local System | iCloud dump, Messages, crypto wallets |
| T1082 | System Information Discovery | iOS version fingerprinting for exploit selection |
| T1041 | Exfiltration Over C2 Channel | Data exfil to sqwas[.]shapelie[.]com |
| T1571 | Non-Standard Port | Exfiltration on ports 8881/8882 |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTP/HTTPS C2 and exfiltration |
| T1584.006 | Compromise Infrastructure: Web Services | Legitimate news site CDN JavaScript compromise |

## Impact Assessment

### Scope
- **Geographic:** At least 8 countries targeted (UAE, Lebanon, Ukraine, Turkey, Argentina, Venezuela, Nigeria, Georgia)
- **Victims:** All iOS users who visited the 9+ compromised news sites during the active exploitation window
- **iOS Coverage:** Nearly complete -- DarkSword covers iOS 18.1.1-18.7.2, Coruna covers iOS 13-17.2.1
- **Data at Risk:** iCloud Keychain (all stored passwords), WiFi passwords, iMessage databases, cryptocurrency wallet keys

### Severity: CRITICAL
- Zero-click exploitation (no user interaction beyond visiting a news website)
- Full device compromise to kernel level
- Credential theft enables cascading compromise of all accounts stored in iCloud Keychain
- Cryptocurrency wallet theft enables immediate financial loss
- WiFi credential theft enables follow-on network compromise
- Compromised government sites (7aac[.]gov[.]ua) suggest targeting of government personnel

## Detection & Remediation

### Immediate Actions
1. **Block domains** at DNS resolver, proxy, and firewall: `cdncounter[.]net`, `shapelie[.]com`
2. **Block ports** 8881 and 8882 to external destinations where not business-required
3. **Search proxy/web logs** for any historical connections to `static[.]cdncounter[.]net` or `sqwas[.]shapelie[.]com`
4. **Search DNS logs** for queries to `cdncounter[.]net` or `shapelie[.]com`
5. **Deploy detection rules** (Sigma, Snort, Suricata, YARA) provided in this report

### iOS Device Remediation
1. **Update iOS** to the latest version patching all six CVEs
2. **Examine Unified Logs** on managed iOS devices for `mediaplaybackd` entries containing DarkSword tags (see Unified Log Indicators above)
3. **Check for artifacts** in `/private/var/tmp/` (keychain-2.db, wifi_passwords.txt, icloud_dump/)
4. **Rotate credentials** for any device confirmed or suspected compromised: all passwords stored in iCloud Keychain, WiFi network passwords, cryptocurrency wallet keys
5. **Consider device wipe** for confirmed compromised devices, as kernel-level compromise may leave persistent artifacts

### Website Operator Remediation (for compromised watering hole sites)
1. **Audit all CDN-hosted JavaScript files** for injected iframes or external script references
2. **Implement Subresource Integrity (SRI)** for all externally hosted scripts
3. **Review CDN access logs** for unauthorized modifications
4. **Implement Content Security Policy (CSP)** headers restricting iframe sources and script sources

## Detection Rules

> **Note:** All detection rules target DarkSword/Coruna-specific infrastructure IOCs and exploit chain artifacts. These are strict, campaign-specific rules with low false positive rates but correspondingly limited shelf life -- they will become ineffective if the actor rotates infrastructure. Layer these with behavioral detections for watering hole patterns.

### Sigma Rules

Three Sigma rules are provided targeting proxy logs and DNS logs:

1. **DarkSword iOS Exploit Kit - Exploit Server HTTP Requests** (proxy): Detects requests to cdncounter[.]net exploit paths
2. **DarkSword iOS Exploit Kit - Exfiltration to shapelie.com** (proxy): Detects connections to shapelie[.]com on exfil ports
3. **DarkSword iOS Exploit Kit - DNS Queries for C2 Domains** (dns): Detects DNS lookups for both C2 domains

See: `rules/sigma/2026-12-24-darksword-coruna-ios-watering-hole.yml`

### Snort Rules (SIDs 2100200-2100208)

Nine Snort rules covering HTTP exploit delivery requests, HTTP exfiltration, and TLS SNI matching.

See: `rules/snort/2026-12-24-darksword-coruna-ios-watering-hole.rules`

### Suricata Rules (SIDs 2200200-2200210)

Eleven Suricata rules using dot-notation sticky buffers for HTTP, TLS SNI, and DNS query detection.

See: `rules/suricata/2026-12-24-darksword-coruna-ios-watering-hole.rules`

### YARA Rules

Four YARA rules targeting JavaScript exploit kit patterns:

1. **DarkSword_iOS_ExploitKit_RCE_Loader** -- Exploit function names and tag strings
2. **DarkSword_iOS_ExploitKit_BeaconShim** -- beacon-shim.js network hook patterns
3. **DarkSword_iOS_ExploitKit_Infrastructure** -- C2 domain references in JS/HTML
4. **DarkSword_iOS_ExploitKit_SandboxEscape** -- Sandbox escape and kernel exploit log tags

See: `rules/yara/2026-12-24-darksword-coruna-ios-watering-hole.yar`

## Sources

1. [iVerify - DarkSword iOS Exploit Kit Explained](https://www.iverify.com/blog/darksword-ios-exploit-kit-explained) (December 2026)
2. [The Hacker News - Hackers Deploy DarkSword on News Sites](https://thehackernews.com/2026/12/hackers-deploy-darksword-on-news-sites.html) (December 2026)
3. [Google Cloud Threat Intelligence - DarkSword iOS Exploit Chain](https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain) (December 2026)
4. [ThreadLinqs Intelligence - TL-2026-8981](https://intel.threadlinqs.com/threat/TL-2026-8981) (December 2026)
