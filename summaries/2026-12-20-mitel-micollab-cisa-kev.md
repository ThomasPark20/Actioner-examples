# Technical Analysis Report: Mitel MiCollab Exploited CVEs -- CISA KEV Addition (2026-12-20)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-20
Version: 1.0 (FINAL)

## Executive Summary

On December 18, 2026, CISA added eight actively exploited Mitel MiCollab and MiVoice Business Solution Virtual Instance (MiVB SVI) vulnerabilities to its Known Exploited Vulnerabilities (KEV) catalog under BOD 26-04, with a federal remediation deadline of December 21, 2026. The most critical flaw is CVE-2026-146888 (CVSS 9.0), an unauthenticated command injection in the Audio, Web and Video Conferencing (AWV) component that requires only a valid active conference call identifier. Seven additional flaws -- spanning command injection, arbitrary file upload, SQL injection, hard-coded credentials, insecure web server configuration, and privilege escalation -- are also confirmed exploited.

Mitel published advisory MISA-2026-0015 on December 2, 2026, with patches released as MiCollab 10.3 HF1 (10.3.0.105) and MiVB SVI R2.1.0.9-6. An updated hardening script was released December 10. Lupovis and Accenture have independently reported active exploitation campaigns targeting AWV to harvest domain credentials, deploy web shells, and stage post-exploitation toolkits including Zerologon, PetitPotam, PwnKit, and Chisel.

This item was previously excluded from the December 19 Actioner digest for limited technical detail for detection. The CISA KEV addition, combined with Lupovis reporting of specific exploitation artifacts (file paths, endpoints, staging files, post-exploitation behavior), now provides enough concrete indicators for advisory-specific detection rules.

## Background

### Mitel MiCollab and AWV

Mitel MiCollab is a unified communications platform used in enterprise environments for voice, video, messaging, and conferencing. The Audio, Web and Video Conferencing (AWV) component provides web-based conferencing functionality, including conference scheduling, slide uploads, and administration. AWV exposes HTTP endpoints on ports 80/443 and is frequently internet-facing. NuPoint Unified Messaging (NPM) provides voicemail and messaging services.

### Timeline

| Date | Event |
|------|-------|
| 2026-11-27 | First detection of attacker toolkit on MiCollab infrastructure (Accenture) |
| 2026-12-02 | Mitel publishes MISA-2026-0015 (revision 1.0) |
| 2026-12-04 | Upload probe against Lupovis sensor |
| 2026-12-10 | Mitel releases updated hardening script; NPM DWR exploitation attempt observed |
| 2026-12-13 | PHP web shell upload attempts observed |
| 2026-12-17 | MISA-2026-0015 updated to revision 3.0 |
| 2026-12-18 | CISA adds 8 Mitel CVEs to KEV catalog |
| 2026-12-21 | CISA federal remediation deadline |

## Technical Analysis

### Exploited Vulnerabilities (8 CVEs)

| CVE | CVSS | Component | Type | Auth | Impact |
|-----|------|-----------|------|------|--------|
| CVE-2026-146888 | 9.0 | AWV | Command injection | None (needs active conference ID) | RCE |
| CVE-2026-146868 | 9.9 | MiCollab Client Service | Arbitrary file upload | Authenticated | Code execution in web server context |
| CVE-2026-155112 | 8.8 | AWV | Command injection | Authenticated | RCE |
| CVE-2026-155111 | 8.1 | AWV | Execution of pre-staged content via insecure web server config | None | Code execution in web server context |
| CVE-2026-155117 | 7.8 | NPM | Privilege escalation via unvalidated config files | Authenticated, local | Elevated command execution |
| CVE-2026-146859 | 7.2 | AWV | Command injection | Authenticated admin | RCE |
| CVE-2026-146857 | 7.2 | AWV | SQL injection | Authenticated admin | OS command execution |
| CVE-2026-146879 | 6.5 | AWV | Hard-coded embedded service account | None | Unauthorized conferencing access |

Mitel states that exploiting these vulnerabilities together can significantly amplify their impact.

### Observed Attack Chain

Based on Lupovis and Accenture reporting, the observed exploitation follows this pattern:

1. **Reconnaissance:** Attackers use Shodan to identify internet-facing MiCollab instances (searches for "MiCollab"), targeting Canada and Germany.

2. **Initial Access (CVE-2026-146888 / CVE-2026-155111):** The attacker submits a malicious request to the AWV conference scheduling upload endpoint at `/awcuser/cgi-bin/vcs_conf_schedule`. The command injection payload is hidden in the uploaded file name. This achieves code execution.

3. **Web Shell Deployment:** Web shells (PHP) are written to the AWV slides directory via path traversal. Files land in `/home/e-smith/awc/slides/`.

4. **Second Stage Retrieval:** A second-stage script is fetched and results returned over plain HTTP. Staging files include `/tmp/r2.sh` and content under `/tmp/h/tmpimp/`.

5. **Credential Harvesting:** The attacker reads MiCollab host secrets using `psql` (database dumping) and `ldapsearch` (domain enumeration) to harvest domain credentials.

6. **Lateral Movement:** Using harvested credentials, attackers deploy a toolkit including:
   - Zerologon, EternalBlue, PetitPotam, DFSCoerce, ShadowCoerce, PrinterBug (domain escalation)
   - PwnKit (Linux root escalation)
   - Chisel (reverse tunnel for persistent access)
   - Tools for reading Veeam `.vbk` backup files

7. **Additional Activity:** A separate operator attempted session cookie brute-forcing against the `vcs_admin` endpoint and command injection via NPM DWR call `RecordingUtils.installRecordingFile`.

### Additional Patched Vulnerabilities (Not Known Exploited)

Seven additional vulnerabilities were patched in MISA-2026-0015 but are not confirmed actively exploited, including three CVSS 10.0 unauthenticated NPM command injection flaws (CVE-2026-155121, CVE-2026-155120, CVE-2026-155119).

## Indicators of Compromise (IOCs)

> **Defanging Convention:** IOCs use defanged notation where applicable.

### File System

| Path | Type | Description |
|------|------|-------------|
| `/home/e-smith/awc/slides/*.php` | Web shell | PHP web shells placed via path traversal from upload endpoint |
| `/home/e-smith/awc/slides/*.sh` | Script | Shell scripts staged in slides directory |
| `/home/e-smith/awc/slides/*.log` | Output | Exploitation output/log files |
| `/home/e-smith/awc/slides/*.out` | Output | Exploitation output files |
| `/tmp/r2.sh` | Second-stage script | Fetched after initial code execution |
| `/tmp/h/tmpimp/` | Staging directory | Toolkit staging directory |

### Endpoint/URL Indicators

| Indicator | Context |
|-----------|---------|
| `/awcuser/cgi-bin/vcs_conf_schedule` | AWV conference scheduling upload endpoint -- command injection vector (CVE-2026-146888) |
| `/slides/*.php` | Web shell access path in AWV |
| `/vcs_admin` | AWV admin endpoint targeted for session cookie brute-forcing |
| `RecordingUtils.installRecordingFile` | NPM DWR call targeted for command injection |

### Process / Behavioral

| Indicator | Context |
|-----------|---------|
| `psql` execution on MiCollab host | Database credential harvesting post-exploitation |
| `ldapsearch` execution on MiCollab host | Domain enumeration post-exploitation |
| Chisel process | Reverse tunnel for persistent access |
| Kerberos AS requests without pre-authentication from MiCollab IP | Kerberoasting from compromised host |
| LDAP bind bursts from MiCollab server address | Domain credential abuse |

### Network

| Indicator | Context |
|-----------|---------|
| AWV accessible on ports 80/443 from internet | Attack surface; Mitel recommends closing external AWV access |

**Note:** No specific attacker IP addresses, domains, or file hashes have been published by Lupovis, Accenture, or Mitel.

## MITRE ATT&CK Mapping
<!-- revision: T1003 replaced with T1552 (Unsecured Credentials); T1068 split into T1068 (PwnKit), T1210 (Zerologon), T1187 (PetitPotam). -->

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Command injection via AWV `vcs_conf_schedule` endpoint |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Shell command execution via injected payloads; `/tmp/r2.sh` staging |
| T1505.003 | Server Software Component: Web Shell | PHP web shells deployed to `/home/e-smith/awc/slides/` |
| T1105 | Ingress Tool Transfer | Second-stage script retrieval and toolkit staging |
| T1552 | Unsecured Credentials | Database credential harvesting via `psql` and LDAP enumeration via `ldapsearch` |
| T1087.002 | Account Discovery: Domain Account | LDAP enumeration of domain accounts from MiCollab host |
| T1572 | Protocol Tunneling | Chisel reverse tunnel for persistent access |
| T1068 | Exploitation for Privilege Escalation | PwnKit for local root privilege escalation |
| T1210 | Exploitation of Remote Services | Zerologon for domain controller compromise |
| T1187 | Forced Authentication | PetitPotam for NTLM relay / forced authentication |

## Detection & Remediation

### Immediate Detection

1. **File system inspection:** Check `/home/e-smith/awc/slides/` for unexpected `.php`, `.sh`, `.log`, or `.out` files (note: `.log` and `.out` may also appear from legitimate AWV operations -- verify content). Check `/tmp/r2.sh` and `/tmp/h/tmpimp/` for staging artifacts.
2. **Process monitoring:** Alert on `psql` or `ldapsearch` execution on MiCollab hosts outside of scheduled maintenance.
3. **Web logs:** Review for POST requests to `/awcuser/cgi-bin/vcs_conf_schedule` and GET/POST requests to `/slides/*.php`.
4. **Network:** Verify AWV is not accessible from untrusted networks on ports 80/443.
5. **Domain controllers:** Hunt for Kerberos AS requests without pre-authentication and LDAP bind bursts originating from MiCollab server IPs.

### Remediation

1. **Patch immediately:** Upgrade MiCollab to 10.3 HF1 (10.3.0.105) or later; upgrade MiVB SVI to R2.1.0.9-6 or later.
2. **Apply hardening:** Deploy Mitel's updated hardening script from KB000129466 (requires Mitel support access; contents not publicly verifiable). Note: mitigations are service-impacting.
3. **Close AWV external access:** Block AWV on ports 80 and 443 from untrusted networks.
4. **Credential rotation:** Reset domain passwords for MiCollab users if their passcodes could match domain credentials.
5. **Forensic review:** If exploitation is suspected, perform full compromise assessment including domain controller review for Zerologon/PetitPotam artifacts.

## Detection Rules

These detections target the observed MiCollab AWV exploitation chain at advisory-specific altitude (strict), based on Lupovis-reported artifacts. Six rules total: two Sigma rules cover host-level indicators (web shell file creation, exploitation staging files); two Snort and two Suricata rules cover network-level indicators (the exploit upload endpoint, web shell access). AWV traffic is typically HTTPS -- network rules fire only where TLS is decrypted or AWV runs on HTTP.
<!-- revision: updated rule count from 7 (3 Sigma + 2 Snort + 2 Suricata) to 6 (2 Sigma + 2 Snort + 2 Suricata) after dropping the reconnaissance commands Sigma rule. -->

### Sigma: Mitel MiCollab AWV Web Shell in Slides Directory
Detects creation of suspicious script/web shell files (.php, .sh) under the AWV slides directory, the observed web shell drop location in MiCollab exploitation campaigns.
**Status:** compile: splunk/log_scale convert exit 0 (sigma check blocked by proxy MITRE data fetch, not a rule issue) · confidence: high
<!-- audit: sigma check fails due to proxy blocking MITRE ATT&CK data download (HTTP 403) — this is an environment issue, not a rule defect. sigma convert --without-pipeline -t splunk exit 0. sigma convert --without-pipeline -t log_scale exit 0. logsource product:linux category:file_event. Path and extension filters are specific to the observed exploitation target. -->
<!-- revision: removed .log and .out from selection_ext — MiCollab AWV may legitimately write log/output files under the slides path. -->
```yaml
title: Mitel MiCollab AWV Web Shell in Slides Directory
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
status: experimental
description: >
    Detects creation of suspicious script or web shell files (.php, .sh)
    under the MiCollab AWV slides directory /home/e-smith/awc/slides/,
    consistent with post-exploitation activity observed in CVE-2026-146888 and
    CVE-2026-155111 exploitation campaigns targeting MiCollab AWV. Threat
    actors upload web shells to this directory via path traversal from the
    conference scheduling upload endpoint.
references:
    - https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015
    - https://thehackernews.com/2026/12/mitel-issues-revised-micollab-hardening.html
    - https://thehackernews.com/2026/12/hackers-exploit-eight-mitel-micollab.html
author: Actioner
date: 2026/12/20
tags:
    - attack.t1505.003
    - attack.t1190
logsource:
    product: linux
    category: file_event
detection:
    selection_path:
        TargetFilename|startswith: '/home/e-smith/awc/slides/'
    selection_ext:
        TargetFilename|endswith:
            - '.php'
            - '.sh'
    condition: selection_path and selection_ext
falsepositives:
    - Legitimate MiCollab conference slide uploads (verify file content and origin)
level: high
```

### Sigma: Mitel MiCollab Post-Exploitation Reconnaissance Commands -- DROPPED
<!-- revision: rule dropped — psql and ldapsearch are standard sysadmin tools with no MiCollab-specific scoping; MiCollab itself calls psql routinely, making this too generic for advisory-specific detection. -->
*Rule removed: `psql`/`ldapsearch` process detection was too generic for advisory-specific altitude. MiCollab itself calls `psql` routinely, and both tools are standard sysadmin utilities with no feasible MiCollab-specific scoping.*

### Sigma: Mitel MiCollab Exploitation Staging Files
Detects creation of files at paths used for exploitation staging in observed MiCollab campaigns: `/tmp/r2.sh` (second-stage script) and `/tmp/h/tmpimp/` (toolkit directory).
**Status:** compile: splunk/log_scale convert exit 0 (sigma check blocked by proxy) · confidence: high
<!-- audit: sigma convert --without-pipeline -t splunk exit 0. sigma convert --without-pipeline -t log_scale exit 0. logsource product:linux category:file_event. Indicators are campaign-specific paths from Lupovis reporting. High confidence — these exact paths are very unlikely in legitimate operations. -->
<!-- revision: removed attack.t1059.004 tag — rule detects file creation, not shell execution; attack.t1105 alone covers it. -->
```yaml
title: Mitel MiCollab Exploitation Staging Files
id: c3d4e5f6-a7b8-9012-cdef-123456789012
status: experimental
description: >
    Detects creation of files associated with observed MiCollab exploitation
    staging, specifically /tmp/r2.sh (second-stage script) and files under
    /tmp/h/tmpimp/ (toolkit staging directory), as reported by Lupovis in
    December 2026 MiCollab AWV exploitation campaigns.
references:
    - https://thehackernews.com/2026/12/mitel-issues-revised-micollab-hardening.html
    - https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015
author: Actioner
date: 2026/12/20
tags:
    - attack.t1105
logsource:
    product: linux
    category: file_event
detection:
    selection_r2:
        TargetFilename: '/tmp/r2.sh'
    selection_tmpimp:
        TargetFilename|startswith: '/tmp/h/tmpimp/'
    condition: selection_r2 or selection_tmpimp
falsepositives:
    - Unlikely in production MiCollab environments
level: high
```

### Snort: Mitel MiCollab AWV Exploit Upload Endpoint
Detects HTTP POST to the AWV conference scheduling upload endpoint `/awcuser/cgi-bin/vcs_conf_schedule`, the observed command injection delivery vector for CVE-2026-146888.
**Status:** compile: snort -T exit 0 · confidence: medium
**FP note:** Will fire on all legitimate external conference scheduling traffic; baseline volume depends on AWV usage. Most useful after external AWV access is restricted per Mitel guidance.
<!-- audit: snort 2.9 -T exit 0. Snort 2.9 syntax with http_method/http_uri content modifiers. Rule keys on POST + URI which is the specific exploitation endpoint. -->
<!-- revision: downgraded confidence from high to medium — rule fires on ALL legitimate POSTs to this endpoint, not just exploit payloads. Added FP note. -->
> **TLS caveat:** AWV traffic is typically HTTPS. This rule fires only where TLS is terminated/decrypted upstream or AWV is configured for plain HTTP.
```snort
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Mitel MiCollab AWV Conference Schedule Upload Command Injection CVE-2026-146888"; flow:established,to_server; content:"POST"; http_method; content:"/awcuser/cgi-bin/vcs_conf_schedule"; http_uri; nocase; fast_pattern; classtype:web-application-attack; reference:url,www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015; reference:cve,2026-146888; metadata:author Actioner, created_at 2026-12-20; sid:2100888; rev:1;)
```

### Snort: Mitel MiCollab AWV Web Shell Access in Slides Directory
Detects HTTP requests to PHP files under the AWV `/slides/` path, the observed web shell access pattern after exploitation.
**Status:** compile: snort -T exit 0 · confidence: medium
<!-- audit: snort 2.9 -T exit 0. Two URI content matches — /slides/ and .php. Medium confidence because legitimate slide access could include .php files in theory, though unlikely. -->
> **TLS caveat:** AWV traffic is typically HTTPS. This rule fires only where TLS is terminated/decrypted upstream or AWV is configured for plain HTTP.
```snort
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Mitel MiCollab AWV Web Shell Access in Slides Directory"; flow:established,to_server; content:"/slides/"; http_uri; nocase; content:".php"; http_uri; nocase; classtype:web-application-attack; reference:url,www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015; reference:cve,2026-155111; metadata:author Actioner, created_at 2026-12-20; sid:2100889; rev:1;)
```

### Suricata: Mitel MiCollab AWV Exploit Upload Endpoint
Detects HTTP POST to the AWV conference scheduling upload endpoint, the observed command injection delivery vector for CVE-2026-146888.
**Status:** compile: suricata -T exit 0 · confidence: medium
**FP note:** Will fire on all legitimate external conference scheduling traffic; baseline volume depends on AWV usage. Most useful after external AWV access is restricted per Mitel guidance.
<!-- audit: suricata 7.0.3 -T exit 0. Dot-notation sticky buffers. Same logic as Snort sid 2100888. -->
<!-- revision: downgraded confidence from high to medium — rule fires on ALL legitimate POSTs to this endpoint, not just exploit payloads. Added FP note. -->
> **TLS caveat:** AWV traffic is typically HTTPS. This rule fires only where TLS is terminated/decrypted upstream or AWV is configured for plain HTTP.
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - Mitel MiCollab AWV Conference Schedule Upload Command Injection CVE-2026-146888"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/awcuser/cgi-bin/vcs_conf_schedule"; nocase; fast_pattern; classtype:web-application-attack; reference:url,www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015; reference:cve,2026-146888; metadata:author Actioner, created_at 2026-12-20; sid:2200888; rev:1;)
```

### Suricata: Mitel MiCollab AWV Web Shell Access in Slides Directory
Detects HTTP requests to PHP files under the AWV `/slides/` path, the observed web shell access pattern after exploitation.
**Status:** compile: suricata -T exit 0 · confidence: medium
<!-- audit: suricata 7.0.3 -T exit 0. Dot-notation sticky buffers. Same logic as Snort sid 2100889. -->
> **TLS caveat:** AWV traffic is typically HTTPS. This rule fires only where TLS is terminated/decrypted upstream or AWV is configured for plain HTTP.
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - Mitel MiCollab AWV Web Shell Access in Slides Directory"; flow:established,to_server; http.uri; content:"/slides/"; nocase; content:".php"; nocase; classtype:web-application-attack; reference:url,www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015; reference:cve,2026-155111; metadata:author Actioner, created_at 2026-12-20; sid:2200889; rev:1;)
```

### YARA: N/A
No file-level malware samples (hashes, byte sequences) have been published for this campaign. YARA rules would require sample artifacts not yet publicly available.

## Limitations and Caveats

1. **No attacker infrastructure IOCs:** Neither Lupovis, Accenture, nor Mitel have published specific IP addresses, domains, or file hashes associated with the exploitation campaigns. Detection is therefore behavior-based, not indicator-based.
2. **Mitel KB behind paywall:** The hardening script contents (KB000129466) require Mitel partner/support access. Specific script actions and configuration details are not publicly available.
3. **Exploitation details secondhand:** The specific exploitation artifacts (paths, endpoints, staging files) come from Lupovis reporting via The Hacker News, not from a first-party Lupovis technical write-up. No Lupovis blog post on this topic was found.
4. **`sigma check` environment limitation:** Sigma validation via `sigma check` failed due to the proxy blocking MITRE ATT&CK data download (HTTP 403). Rules were validated via `sigma convert` to Splunk and LogScale (all exit 0), confirming valid YAML structure and detection logic.

## Sources

- [Mitel Product Security Advisory MISA-2026-0015](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015) -- primary vendor advisory: 15 CVEs, affected versions, patch versions, exploitation confirmation
- [The Hacker News -- Hackers Exploit Eight Mitel MiCollab Flaws](https://thehackernews.com/2026/12/hackers-exploit-eight-mitel-micollab.html) -- detailed CVE table, Lupovis exploitation observations, IOC file paths and endpoints
- [The Hacker News -- Mitel Issues Revised MiCollab Hardening Script](https://thehackernews.com/2026/12/mitel-issues-revised-micollab-hardening.html) -- hardening script context, Lupovis second-actor detailed exploitation chain, staging paths, toolkit inventory
- [Security Affairs -- CISA Adds Acronis and Mitel Flaws to KEV](https://securityaffairs.com/205952/security/u-s-cisa-adds-acronis-and-mitel-flaws-to-its-known-exploited-vulnerabilities-catalog.html) -- CISA KEV context, CVE table confirmation
- [CCCS Advisory AV26-1227](https://cyber.gc.ca/en/alerts-advisories/mitel-security-advisory-av26-1227) -- Canadian Cyber Centre alert, affected version confirmation
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) -- KEV entries for all 8 CVEs, added 2026-12-18
- [CISA Alert -- Adds 10 Known Exploited Vulnerabilities](https://www.cisa.gov/news-events/alerts/2026/12/18/cisa-adds-10-known-exploited-vulnerabilities-catalog) -- CISA alert with BOD 26-04 reference

---
*Report generated by Actioner*
