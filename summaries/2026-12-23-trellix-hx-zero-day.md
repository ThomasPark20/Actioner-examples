# Technical Analysis Report: Trellix HX Console Zero-Day Exploitation (2026-12-23)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-23
Version: 1.0 (FINAL)
<!-- revision: v0.1→v1.0 FINAL per critic review 2026-12-23. Dropped SSRF Sigma rule (unconfirmed param, high FP). Fixed femex Sigma (removed T1059, level high→medium). Promoted Snort/Suricata scoping caveats to visible prose. Relabeled sources 8/9 as secondary. Added T1005 weak-fit caveat. Added single-indicator coverage note to Detection Rules preamble. -->

## Executive Summary

Trellix confirmed on December 5, 2026 that attackers were actively exploiting zero-day vulnerabilities in its HX Console endpoint security appliance, following reports from a small number of customers. Three critical CVEs were subsequently published on December 14: CVE-2026-13403 (CVSS 4.0 10.0), an unauthenticated server-side request forgery (SSRF) in a PDF generation endpoint leading to remote command execution; CVE-2026-107105 (CVSS 4.0 9.2), an authorization bypass enabling arbitrary file upload to the security content update directory; and CVE-2026-107101 (CVSS 4.0 9.2), an authentication bypass via host header injection exposing protected information. All three affect HX Console version 10.0.5 and all prior versions. Trellix has not disclosed which CVE was the actively exploited zero-day, though multiple sources attribute exploitation to CVE-2026-13403. No public proof-of-concept code or public IOCs (hashes, IPs, domains) have been released; Trellix provides IOCs to customers on request. The exploitation window began before December 5 and automatic patching started December 12. Organizations running HX appliances should treat any internet-facing instance that was unpatched before December 12 as potentially compromised.

## Background: Trellix HX Console

Trellix HX (formerly FireEye HX) is a widely deployed endpoint detection and response (EDR) appliance used by enterprise and government organizations to detect, investigate, and contain advanced threats. The HX Console is the centralized management server that coordinates endpoint agents, distributes security content packages, and provides the investigation interface. HX appliances are deployed as HX Primary (the main management server) and HX-DMZ (a demilitarized zone proxy for agents communicating from untrusted networks). The HX Console manages agent trust via PKI keys and can push security content updates to all managed endpoints, making a compromised controller a significant pivot point. Trellix Endpoint Security (the former McAfee ENS product) is a separate product and is not affected by these vulnerabilities.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| Before 2026-12-05 | Unknown threat actors exploit zero-day vulnerability in internet-facing HX Console appliances |
| 2026-12-05 | Trellix Threat Research confirms active exploitation after reports from a small number of HX customers |
| 2026-12-07 | Hotfix 22 released for manual application |
| 2026-12-08 | Trellix publishes Security Notification Service advisory |
| 2026-12-12 | Hotfix 25 (5.3.x HF2 / 10.0.x HF3) auto-deployed to online HX appliances; also disables and uninstalls HX Host Remediation Module |
| 2026-12-13 | Hardening guidance sent to customers; IOCs available on request |
| 2026-12-14 | CVE-2026-13403, CVE-2026-107105, CVE-2026-107101 published; Security Content 999.108 and 999.208 distributed |
| 2026-12-15 | Dutch NCSC publishes advisory NCSC-2026-0568 confirming exploitation; Ireland NCSC follows |
| 2026-12-16 | HX-DMZ Hotfix 1 with Security Content 999.110 and 999.210; updated IOCs distributed; ENISA EUVD lists all three as exploited |
| 2026-12-22 | Canadian Centre for Cyber Security (CCCS) issues advisory AV26-1293 |

## Root Cause: Unauthenticated SSRF in PDF Generation Endpoint

The primary vulnerability (CVE-2026-13403) is an unauthenticated server-side request forgery in the HX Console's PDF generation endpoint. The endpoint accepts a query parameter (reported as `code`) without validation, allowing an attacker to inject URLs or commands that the server processes internally. This SSRF can be escalated to arbitrary command execution on the appliance operating system. The attack requires only network access to the HX controller's agent-facing web service, with no authentication needed (CVSS v4.0 vector: AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H). Internet-facing HX appliances are the primary attack surface.

## Technical Analysis of the Malicious Payload

### 1. CVE-2026-13403: SSRF to Command Execution (CVSS 10.0)

**CWE-918 (Server-Side Request Forgery) / CAPEC-664**

The HX Console exposes a PDF generation endpoint accessible without authentication. An attacker-supplied query parameter is passed into a server-side operation without validation, triggering SSRF behavior that leads to arbitrary OS command execution on the HX appliance. The exact endpoint path is unpublished; however, Trellix's advisory specifically recommends blocking the `/femex/` path and other non-agent paths at an inspecting proxy. The parameter name `code` is reported by threat intelligence sources but is not confirmed by Trellix. No public proof-of-concept exploit has been verified.

### 2. CVE-2026-107105: Authorization Bypass and File Upload (CVSS 9.2)

**CWE-288 (Authentication Bypass Using an Alternate Path or Channel) / CAPEC-115**

Crafted data bypasses the authorization mechanism, allowing an unauthenticated attacker to upload arbitrary files to the security content update directory. This is significant because the HX Console distributes security content packages to all managed endpoint agents, potentially enabling malicious content distribution to the entire managed fleet.

### 3. CVE-2026-107101: Authentication Bypass via Host Header Injection (CVSS 9.2)

**CWE-290 (Authentication Bypass by Spoofing) / CAPEC-115**

Host header injection bypasses the authentication mechanism and exposes protected information from the HX Console. This could allow an attacker to extract sensitive configuration data, agent keys, or other protected information from the management server.

### 4. Attack Surface and Exposure

Exploitation requires network access to the HX controller's agent-facing web service. The critical exposure points are:
- The agent-facing web service (typically internet-facing for remote agent communication)
- The `/femex/` non-agent endpoint path
- Management port 3000
- WebUI and SSH interfaces

Trellix advises treating any internet-facing appliance that was unpatched before the fix as potentially compromised. Because the HX controller manages endpoint agents and stores PKI trust material, a compromised controller creates risk to all managed endpoints.

### 5. Anti-Forensics / Evasion Considerations

Trellix warns that on-box forensic checks on a compromised appliance may be unreliable, as a successful attacker may have altered logs. The automatic hotfix deployment also detects and removes malicious code and artifacts, which means a clean post-patch check does not prove there was no intrusion. Offline disk images are recommended for reliable forensic analysis. A reboot is required before treating a clean compromise check result as confirmed.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`, `c2[.]attacker[.]net`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`, `192.168[.]1[.]100`)
> - Email addresses: `[at]` replacing @ (e.g., `attacker[at]evil[.]com`)

**Note:** Trellix has not publicly released IOCs (hashes, IP addresses, domains, or malware samples). IOCs are provided to customers on request through Trellix support (article 000015975). The indicators below are limited to structural/behavioral artifacts documented in public advisories.

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| Trellix HX Console | <= 10.0.5 (all prior versions) | Unauthenticated SSRF, auth bypass, and file upload vulnerabilities |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| HX Appliance | Security content update directory | N/A (not public) | CVE-2026-107105 upload target; malicious files staged for distribution to managed endpoints |

### Network

| Type | Value | Context |
|------|-------|---------|
| Endpoint Path | `/femex/` | Non-agent path flagged for proxy blocking; potential exploitation vector |
| Port | 3000 | HX Console management port; restrict to trusted hosts |
| Security Content | 999.108 / 999.208 | Minimum safe Security Content version for HX Primary 10.0.x and 5.3.3 |
| Security Content | 999.109 / 999.209 | Minimum safe Security Content version for HX Primary 5.3.0-5.3.2 |
| Security Content | 999.110 / 999.210 | Minimum safe Security Content version for HX-DMZ 10.0.4-10.0.5 |

### Behavioral

- Unexpected HTTP requests to PDF generation endpoints or the `/femex/` path from external or untrusted sources
- Requests containing SSRF payloads (internal/loopback/metadata URLs) in the `code` query parameter
- Unusual command execution or process activity on the HX appliance OS
- Outbound connections from the HX Console to unexpected destinations
- Administrative changes to the HX Console without corresponding maintenance records
- Unexpected modifications to security content packages or the content update directory
- Absence of the HX Host Remediation Module after patching (expected behavior post-Hotfix 25)

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Exploitation of unauthenticated SSRF in internet-facing HX Console appliance |
| T1059 | Command and Scripting Interpreter | CVE-2026-13403 enables arbitrary command execution on the appliance OS (capability; observed use not detailed) |
| T1105 | Ingress Tool Transfer | CVE-2026-107105 enables file upload to the security content update directory (capability mapping) |
| T1552.001 | Unsecured Credentials: Credentials In Files | CVE-2026-107101 enables access to protected information on the HX Console, potentially including stored credentials and PKI keys (capability mapping; replaces T1005 which was a weak fit) |
| T1072 | Software Deployment Tools | Potential abuse of the HX content distribution mechanism to push malicious content to managed endpoints (capability mapping) |

## Impact Assessment

**Breadth:** Trellix HX is deployed across enterprise, government, and critical infrastructure organizations worldwide. All versions up to and including 10.0.5 are affected. Exploitation requires only network access to the agent-facing web service, which is commonly internet-exposed for remote agent management.

**Depth:** A compromised HX Console grants an attacker full OS-level command execution on the management server. Because the controller manages endpoint agents via PKI trust and distributes security content, a compromise could cascade to all managed endpoints. The authorization bypass (CVE-2026-107105) specifically allows writing to the security content update directory, creating a potential supply-chain-like distribution vector.

**Stealth:** The vendor warns that on-box forensic checks may be unreliable on a compromised appliance, and the automatic hotfix cleans malicious artifacts, potentially destroying forensic evidence. The attack start date is unknown, so the exposure window may extend well before the December 5 confirmation date.

## Detection & Remediation

### Immediate Detection

1. **Verify patch status on all HX appliances:**
   ```
   show images hotfix
   ```
   Confirm 5.3.x HF2 or 10.0.x HF3 is installed.

2. **Review reverse proxy / web server logs** for requests to:
   - The `/femex/` endpoint path
   - Any PDF generation endpoints
   - Requests with the `code` parameter containing URLs, internal addresses, or HTML markup

3. **Audit network exposure:**
   - Identify all HX appliances whose agent service, WebUI, SSH, or port 3000 is reachable from the internet
   - Check firewall logs for external connections to these services

4. **Request IOCs from Trellix** (support article 000015975) and conduct retrospective threat hunting.

### Remediation

**Priority-ordered steps:**

1. **Verify hotfix installation** on all HX Primary and HX-DMZ appliances (including lab, DR, and MSP-managed units)
2. **Disconnect HX-DMZ appliances** from the network and apply HX-DMZ Hotfix 1 with Security Content 999.110/999.210
3. **Install hotfixes manually** on offline or air-gapped appliances
4. **Run the Trellix-provided compromise check** or analyze offline disk images (on-box checks may be unreliable)
5. **Reboot before confirming** a clean result
6. **If any IOC is found:** rebuild from clean image, rotate all PKI keys, re-enroll all agents
7. **Confirm Security Content levels** meet the minimum requirements:

| Appliance | Minimum Security Content |
|-----------|--------------------------|
| HX Primary 10.0.5, 10.0.4, 10.0.2, 10.0.1, 5.3.3 | 999.108 / 999.208 |
| HX Primary 5.3.0-5.3.2 | 999.109 / 999.209 |
| HX-DMZ 10.0.5, 10.0.4 | 999.110 / 999.210 |

### Long-Term Hardening

- Remove direct internet exposure of HX controllers wherever possible; place behind inspecting proxy
- Block non-agent paths (including `/femex/`) at the proxy layer
- Restrict WebUI, SSH, and management port 3000 to trusted IP ranges only
- Place HX management interfaces on a dedicated management network (per NCSC-NL recommendation)
- Obtain and apply the HXD-to-HX communication hardening guidance from Trellix Customer Success Manager
- Update incident response playbooks to account for the removal of the HX Host Remediation Module (disabled by Hotfix 25)
- Confirm Security Content updates run at regular intervals

## Detection Rules

These detections target the advisory-specific artifacts from the Trellix HX Console zero-day exploitation (CVE-2026-13403, CVE-2026-107105, CVE-2026-107101). Rules key on the `/femex/` endpoint path (recommended for proxy blocking by Trellix). Because Trellix has not published specific IOCs (hashes, IPs, domains), these rules detect exploitation attempts against the known attack surface rather than post-compromise artifacts. **Coverage caveat:** All surviving detection rules key on a single indicator -- the `/femex/` endpoint path. Coverage is therefore narrow and will improve when Trellix or the research community publishes additional technical detail (e.g., confirmed parameter names, exploit payloads, or file-level IOCs). Compiles does not equal fires -- verify in your environment with reverse proxy or web server logs fronting the HX controller.

### Sigma: Trellix HX Console Access to Non-Agent femex Endpoint
Detects HTTP requests to the `/femex/` path, which Trellix flagged as a non-agent endpoint to block at an inspecting proxy.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check failed due to MITRE ATT&CK data download proxy error (not a rule issue); splunk convert exit 0; log_scale convert exit 0. No pipeline-mapped conversion available for webserver category. The /femex/ path is advisory-specific but its role in the exploitation chain is not fully documented, so confidence is medium rather than high. FP: legitimate admin access to femex endpoint from management hosts. -->
```yaml
title: Trellix HX Console Access to Non-Agent femex Endpoint
id: 7c3a8e1f-4b2d-4f9e-a6c1-8d5e7f0b3a92
status: experimental
description: >
    Detects HTTP requests to the /femex/ path on Trellix HX Console appliances.
    This non-agent endpoint was flagged in the Trellix security advisory for
    CVE-2026-13403 as a path to block at an inspecting proxy. Requests to this
    path from untrusted sources may indicate exploitation attempts of the SSRF
    vulnerability in the PDF generation feature.
references:
    - https://cyberpress.org/trellix-confirms-zero-day-attacks/
    - https://windowsforum.com/news/trellix-hx-zero-day-patch-cve-2026-13403-and-two-other-flaws-check-for-compromise.457485/
    - https://intel.threadlinqs.com/threat/TL-2026-8960
author: Actioner
date: 2026-12-23
tags:
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|contains: '/femex/'
    condition: selection
falsepositives:
    - Legitimate administrative access to the HX Console femex endpoint from authorized management hosts
level: medium
```

### Sigma: Trellix HX Console SSRF via Code Parameter -- DROPPED
<!-- revision: rule dropped per review -- the `code` parameter name is unconfirmed by Trellix, the SSRF pattern is generic, and OAuth/redirect traffic causes high FP rates. Will revisit if Trellix publishes confirmed parameter details. -->
> **Rule removed:** The SSRF-via-`code`-parameter Sigma rule was dropped during review. The parameter name is unconfirmed by Trellix, the detection pattern is generic SSRF hunting, and legitimate OAuth/redirect traffic produces an unacceptable false-positive rate.

### Snort: Trellix HX Console femex Path Access
Detects HTTP requests containing the `/femex/` URI path, the non-agent endpoint Trellix recommended blocking.
**Status:** compile ✅ compiles · confidence: medium
**Scoping note:** This rule matches any HTTP request to `/femex/` across `$HTTP_PORTS`. For production use, scope `$HOME_NET` to your HX Console destination IPs to reduce noise. False positives include legitimate management access to the femex endpoint.
<!-- audit: snort -c minimal.conf -T exit 0. Snort 2.9.20 with tcp protocol and http_uri buffer. -->
```snort
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Trellix HX Console Access to Non-Agent femex Path (CVE-2026-13403)"; flow:established,to_server; content:"/femex/"; http_uri; fast_pattern; classtype:web-application-attack; reference:url,cyberpress.org/trellix-confirms-zero-day-attacks/; reference:cve,2026-13403; sid:2100101; rev:1;)
```

### Suricata: Trellix HX Console femex Path Access
Detects HTTP requests containing the `/femex/` URI path using Suricata's dot-notation HTTP buffers.
**Status:** compile ✅ compiles · confidence: medium
**Scoping note:** This rule matches any HTTP request to `/femex/` from `$EXTERNAL_NET`. For production use, scope `$HOME_NET` to your HX Console destination IPs to reduce noise. False positives include legitimate management access to the femex endpoint.
<!-- audit: suricata -T -S exit 0 (Suricata 7.0.3). Uses http.uri dot-notation buffer. -->
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - Trellix HX Console Access to Non-Agent femex Path (CVE-2026-13403)"; flow:established,to_server; http.uri; content:"/femex/"; fast_pattern; classtype:web-application-attack; reference:url,cyberpress.org/trellix-confirms-zero-day-attacks/; reference:cve,2026-13403; metadata:author Actioner, created_at 2026-12-23; sid:2200101; rev:1;)
```

### YARA: N/A
No file-level indicators (malware samples, hashes, byte patterns, or distinctive strings) have been publicly disclosed for this threat. Trellix provides IOCs to customers on request; if file hashes or samples become available, YARA rules should be generated.

## Lessons Learned

1. **Security appliances are high-value targets.** Endpoint security management consoles hold PKI trust keys and can push content to all managed endpoints, making them an attractive pivot point for attackers. Compromising a single HX Console could grant access to the entire managed endpoint fleet.

2. **Internet-facing management interfaces are a persistent risk.** The exploitation required only network access to the agent-facing web service, which is commonly exposed to the internet for remote agent communication. Organizations should minimize the attack surface of management appliances by placing them behind inspecting proxies and restricting access to trusted networks.

3. **Vendor IOC transparency matters.** The lack of publicly available IOCs hinders community defense and independent threat hunting. Organizations dependent on Trellix HX must actively request IOCs and cannot rely on public threat intelligence feeds for this threat.

4. **Automatic patching has limitations.** While Trellix's automatic deployment of Hotfix 25 was fast (7 days from confirmation to auto-push), offline and air-gapped appliances required manual intervention. The hotfix also disabled the HX Host Remediation Module, impacting existing IR playbooks.

5. **Post-patch forensics are complicated.** The hotfix automatically removes malicious artifacts, potentially destroying evidence. Organizations should capture disk images before patching when compromise is suspected.

## Sources

<!-- Every source MUST be a markdown link [Name](URL). A source without a URL is a bug. -->

- [CyberPress - Trellix Confirms Zero-Day Attacks Targeting Internet-Facing HX Appliances](https://cyberpress.org/trellix-confirms-zero-day-attacks/) -- primary reporting on exploitation confirmation, timeline, and remediation steps
- [WindowsForum - Trellix HX Zero-Day: Patch CVE-2026-13403 and Two Other Flaws](https://windowsforum.com/news/trellix-hx-zero-day-patch-cve-2026-13403-and-two-other-flaws-check-for-compromise.457485/) -- detailed remediation matrix, timeline, and conflicting KEV status analysis
- [ThreadLinqs - Trellix HX Console Zero-Day Exploitation (TL-2026-8960)](https://intel.threadlinqs.com/threat/TL-2026-8960) -- CVE technical details, CWE/CAPEC mapping, MITRE ATT&CK mapping, and behavioral hunt guidance
- [Ostorlab - Trellix HX Console RCE Exploited as Zero-Day](https://blog.ostorlab.co/trellix-hx-console-rce-cve-2026-13403.html) -- remediation matrix by appliance type and Security Content versions
- [Tuskira Advisory - CVE-2026-13403](https://www.tuskira.ai/advisories/cve-2026-13403) -- CVE detail table, attack surface analysis, and interim mitigation controls
- [Mallory.ai - CVE-2026-13403](https://mallory.ai/vulnerabilities/CVE-2026-13403) -- CVSS vector analysis, exploitation claim tracking, and patch mapping
- [CEOEconomy - Trellix Confirms Hackers Exploited Critical Flaw](https://ceoeconomy.com/article/trellix-confirms-hackers-exploited-critical-flaw-in-hx-security-applia) -- Trellix exploitation confirmation and auto-deployment timeline
- [ZeroHour.day (secondary, citing CCCS Advisory AV26-1293)](https://zerohour.day/item/8ed83f51eafdf5bbdc782f3ba0cac72dbf07dc41) -- secondary reference aggregating CCCS advisory on Trellix HX exploitation; primary CCCS source not directly linked
- [WindowsForum (citing Dutch NCSC Advisory NCSC-2026-0568)](https://windowsforum.com/news/trellix-hx-zero-day-patch-cve-2026-13403-and-two-other-flaws-check-for-compromise.457485/) -- secondary reference citing Netherlands NCSC confirmation of exploitation; links to WindowsForum article, not the primary NCSC-NL advisory

---
*Report generated by Actioner (FINAL v1.0)*
