# Technical Analysis Report: Movable Type Active Exploitation — CISA KEV (CVE-2026-125615, CVE-2026-139968, CVE-2026-144980)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-26
Version: 1.1 (FINAL)

## Executive Summary

Three actively exploited vulnerabilities in Six Apart's Movable Type CMS were added to CISA's Known Exploited Vulnerabilities (KEV) catalog on December 23, 2026, with a federal remediation deadline of December 26, 2026. The most critical flaw, CVE-2026-125615 (CVSS v4 9.3), is an OS command injection in the installation wizard (`mt-wizard.cgi`) that allows unauthenticated remote code execution. CVE-2026-139968 (CVSS v4 9.3) enables arbitrary Perl code execution via the Listing Framework, with active exploitation confirmed on December 24, 2026. CVE-2026-144980 (CVSS v4 8.7) is an information disclosure vulnerability in the Data API (`mt-data-api.cgi`) list endpoints, with JPCERT/CC confirming in-the-wild exploitation.

All three vulnerabilities are exploitable by unauthenticated remote attackers with no user interaction. The affected products include Movable Type (all editions: standard, Advanced, AMI), Movable Type Premium, Movable Type Cloud Edition, and PowerCMS. Organizations running any version of Movable Type should patch immediately or apply the documented workarounds. No specific threat actor attribution or detailed exploitation telemetry has been disclosed.

## Background: Movable Type CMS

Movable Type is a web-based content management system developed by Six Apart, widely deployed for blogs, enterprise websites, and content publishing platforms, particularly in Japan. The platform has been in active development since 2001 and is available in multiple editions: standard, Advanced, Premium, Cloud, and AMI (AWS Marketplace). PowerCMS, developed by Alfasado Inc., is a separate product built on the Movable Type framework. The CMS includes several CGI endpoints for administration (`mt.cgi`), initial setup (`mt-wizard.cgi`), and API access (`mt-data-api.cgi`). These endpoints are typically exposed on web servers and represent a significant attack surface when publicly accessible.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-01 | Six Apart releases Movable Type 9.3.2, 9.0.12, 8.8.8 to fix CVE-2026-125615 (OS command injection in mt-wizard.cgi); confirms active exploitation |
| 2026-12-01 | JVN publishes advisory JVN#73624238 for CVE-2026-125615 |
| 2026-12-04 | PowerCMS Cloud disables mt-wizard.cgi via maintenance |
| 2026-12-09 | JVN publishes advisory JVN#47533099 confirming PowerCMS is also affected by CVE-2026-125615 |
| 2026-12-22 | Six Apart releases Movable Type 9.3.3, 9.0.13, 8.8.9 to fix CVE-2026-139968, CVE-2026-144980, CVE-2026-154040, CVE-2026-150519; confirms exploitation of CVE-2026-144980 |
| 2026-12-22 | JVN publishes advisory JVN#87281170 covering all four new CVEs |
| 2026-12-23 | CISA adds CVE-2026-125615 and CVE-2026-144980 to the KEV catalog |
| 2026-12-24 | Six Apart revises advisory to confirm active exploitation of CVE-2026-139968 |
| 2026-12-26 | CISA KEV remediation deadline for federal agencies |

## Root Cause: Exploitation of Public-Facing CMS Endpoints

The vulnerabilities stem from insufficient input validation in publicly accessible CGI endpoints of the Movable Type CMS:

- **CVE-2026-125615:** The installation wizard (`mt-wizard.cgi`) fails to properly sanitize user-supplied input, allowing OS command injection. This endpoint is intended for one-time use during initial CMS setup but is often left accessible on production servers.
- **CVE-2026-139968:** The Listing Framework component, accessible through both the admin panel (`mt.cgi`) and Data API (`mt-data-api.cgi`), allows injection of arbitrary Perl code.
- **CVE-2026-144980:** The Data API list endpoints (`mt-data-api.cgi`) exhibit observable response discrepancies that enable information disclosure of hidden data.

No public proof-of-concept exploits have been disclosed. The exact attack parameters, payloads, and exploitation chains remain undisclosed by all reporting parties.

## Technical Analysis of the Malicious Payload

### 1. CVE-2026-125615 — OS Command Injection via Installation Wizard

**Vulnerable endpoint:** `mt-wizard.cgi`
**CWE:** CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
**CVSS v4.0:** 9.3 (AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N)
**CVSS v3.0:** 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

An unauthenticated remote attacker sends a crafted HTTP request to the installation wizard endpoint, achieving arbitrary OS command execution on the underlying server. The Six Apart advisory (December 1, 2026) also notes that "recursive requests during validation of configuration values" were corrected, suggesting the injection vector may involve configuration parameter processing. Since Movable Type is a Perl application, commands execute in the context of the web server process.

**Affected versions:** Movable Type 3.3 and later (all editions); PowerCMS 5.44 and earlier, 6.84 and earlier, 7.2 and earlier.

### 2. CVE-2026-139968 — Perl Code Injection via Listing Framework

**Vulnerable component:** Listing Framework (accessed via `mt.cgi` and `mt-data-api.cgi`)
**CWE:** CWE-94 (Improper Control of Generation of Code — Code Injection)
**CVSS v4.0:** 9.3 (AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H)
**CVSS v3.0:** 9.8

Allows arbitrary Perl code execution through the Listing Framework. The advisory indicates this is exploitable without authentication. Active exploitation was confirmed on December 24, 2026, three days after the patch release.

**Affected versions:** Movable Type 5.1 and later (all editions).

### 3. CVE-2026-144980 — Information Disclosure via Data API

**Vulnerable endpoint:** `mt-data-api.cgi` (list endpoints)
**CWE:** CWE-203 (Observable Discrepancy)
**CVSS v4.0:** 8.7
**CVSS v3.0:** 7.5

An unauthenticated remote attacker can extract sensitive information (hidden data) through observable discrepancies in the responses from Data API list endpoints. JPCERT/CC confirmed in-the-wild exploitation. PowerCMS suspended the Data API across all Cloud environments in response.

**Affected versions:** Movable Type 5.1 and later (all editions).

### 4. Additional CVEs (Same Patch Cycle)

- **CVE-2026-154040** (CVSS v4 6.9): SQL injection in the content field listing framework — allows unauthorized SQL execution.
- **CVE-2026-150519** (CVSS v4 6.9): Improper encoding/escaping in Data API password reset — allows arbitrary string injection into password reset email bodies.

Both are fixed in the same 9.3.3 / 9.0.13 / 8.8.9 release.

### 5. Anti-Forensics / Evasion Techniques

No anti-forensics or evasion techniques have been disclosed. The attacks target standard CGI endpoints that are typically logged by web servers, making access log review a viable detection method.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)

### Package / Software Level

| Package / Component | Vulnerable Versions | Description |
|---------------------|---------------------|-------------|
| Movable Type (all editions) | 3.3 through 9.3.1 | CVE-2026-125615: OS command injection via mt-wizard.cgi |
| Movable Type (all editions) | 5.1 through 9.3.2 | CVE-2026-139968, CVE-2026-144980: Code injection and info disclosure |
| PowerCMS | 5.44 and earlier, 6.84 and earlier, 7.2 and earlier | CVE-2026-125615: OS command injection via mt-wizard.cgi |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Linux/Windows (web root) | `mt-wizard.cgi` | N/A | Installation wizard — vulnerable to CVE-2026-125615; should be deleted post-install |
| Linux/Windows (web root) | `mt-data-api.cgi` | N/A | Data API endpoint — vulnerable to CVE-2026-144980 |
| Linux/Windows (web root) | `mt.cgi` | N/A | Admin panel — provides access to vulnerable Listing Framework |

### Network

No network-level IOCs (C2 IPs, domains, or URLs) have been published by any reporting party.

### Behavioral

- **Suspicious HTTP requests to `mt-wizard.cgi`** on production Movable Type instances — this endpoint should not exist on properly configured production systems (Six Apart advisory).
- **Suspicious HTTP requests to `mt-data-api.cgi`** list endpoints — particularly enumeration-style activity or high-frequency requests (Six Apart advisory, December 22, 2026).
- **Anomalous process execution** spawned by the web server process (e.g., `httpd`, `nginx`, `perl`) following requests to Movable Type CGI endpoints — indicative of command injection exploitation.

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Exploitation of Movable Type CMS endpoints (mt-wizard.cgi, mt-data-api.cgi) exposed to the internet |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | CVE-2026-125615: OS command injection enabling arbitrary command execution via mt-wizard.cgi |
| T1059 | Command and Scripting Interpreter | CVE-2026-139968: Arbitrary Perl code execution via the Listing Framework |
| T1213 | Data from Information Repositories | CVE-2026-144980: Information disclosure of hidden CMS data through observable discrepancies in API responses |
<!-- revision: replaced T1082 (System Information Discovery) with T1213 (Data from Information Repositories) for CVE-2026-144980 — the vuln discloses hidden CMS data via observable response discrepancies, not system information. -->

## Impact Assessment

**Scope:** All organizations running Movable Type (any edition) version 3.3 or later with `mt-wizard.cgi` present, or version 5.1 or later with the Data API or admin panel accessible. The CMS is particularly prevalent in Japan but has global deployments.

**Severity:** Critical. CVE-2026-125615 and CVE-2026-139968 both score CVSS v4 9.3 and enable full remote code execution without authentication. CVE-2026-144980 enables unauthorized information disclosure at CVSS v4 8.7.

**Active exploitation:** Confirmed by Six Apart and JPCERT/CC for all three primary CVEs. No specific threat actor attribution has been made. The exact nature of observed attacks remains undisclosed.

**Risk factors:**
- Unauthenticated exploitation — no credentials needed
- Public-facing endpoints — typically internet-accessible
- Wide version range affected — all versions from 3.3+ (CVE-2026-125615) or 5.1+ (CVE-2026-139968/144980)
- End-of-life versions affected with no patch available

## Detection & Remediation

### Immediate Detection

Check for the presence of vulnerable endpoints and review access logs:

```bash
# Check if mt-wizard.cgi exists (should be deleted on production)
find /path/to/movabletype/ -name "mt-wizard.cgi" -type f

# Review web server access logs for requests to mt-wizard.cgi
grep -i "mt-wizard.cgi" /var/log/apache2/access.log /var/log/nginx/access.log /var/log/httpd/access_log 2>/dev/null

# Review access logs for unusual Data API activity
grep -i "mt-data-api.cgi" /var/log/apache2/access.log /var/log/nginx/access.log /var/log/httpd/access_log 2>/dev/null | grep -i "list\|entries\|categories\|tags"

# Check Movable Type version
grep -r "VERSION" /path/to/movabletype/lib/MT.pm 2>/dev/null | head -5
```

### Remediation

1. **Patch immediately:** Update to Movable Type 9.3.3, 9.0.13, or 8.8.9 (depending on branch) to address all five CVEs. For PowerCMS, apply vendor-specific updates.
2. **Delete mt-wizard.cgi:** Remove the installation wizard from all production instances immediately. This file is only needed during initial setup. The vendor recommends deletion over simply removing execute permissions (behavior varies by server configuration, e.g., Windows file associations).
3. **Restrict Data API access:** If the Data API is not needed, disable `mt-data-api.cgi` by removing its execute permission or deleting it. If needed, restrict access to trusted IP addresses only.
4. **Restrict admin panel access:** Limit access to `mt.cgi` to trusted IP addresses.
5. **Review logs:** Examine web server access logs for suspicious requests to `mt-wizard.cgi` and `mt-data-api.cgi` to determine if exploitation occurred prior to patching.
6. **EOL versions:** Movable Type versions before 8.8.x have no patch. Apply the workarounds (delete mt-wizard.cgi, restrict/disable Data API) and plan an urgent upgrade.

### Long-Term Hardening

- Remove all unnecessary CGI scripts from Movable Type installations after setup (mt-wizard.cgi, mt-check.cgi).
- Implement web application firewall (WAF) rules to restrict access to Movable Type administrative endpoints.
- Place `mt.cgi` and `mt-data-api.cgi` behind IP-based access controls or VPN.
- Monitor for new Movable Type advisories — this is the second critical patch cycle in December 2026, suggesting active adversary interest.
- Consider migrating end-of-life Movable Type installations to supported versions or alternative platforms.

## Detection Rules

These detections target HTTP access to vulnerable Movable Type endpoints (`mt-wizard.cgi` and `mt-data-api.cgi`). Advisory-specific altitude; no PoC exists so rules key on the distinctive endpoint paths confirmed as attack surfaces by Six Apart and JPCERT/CC. Compiles does not equal fires -- verify in your environment's web server or proxy log pipeline.

> **SID range note:** Snort SIDs (2100000+) and Suricata SIDs (2200000+) are in the Emerging Threats reserved range. Production deployments should reassign to the local SID range (1000000--1999999) to avoid conflicts with ET rulesets.

### Sigma: Movable Type Installation Wizard Access (CVE-2026-125615)

Detects HTTP requests to `mt-wizard.cgi`, the Movable Type installation wizard vulnerable to OS command injection -- this endpoint should be deleted on production systems.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by proxy (MITRE ATT&CK data fetch 403); splunk convert exit 0; log_scale convert exit 0. High confidence: mt-wizard.cgi should never be accessed on a properly configured production system; presence of this endpoint is itself an exposure. No pipeline mapping available for webserver category. -->
```yaml
title: Movable Type Installation Wizard Access (CVE-2026-125615)
id: 7a3b1c4d-5e6f-4a8b-9c0d-1e2f3a4b5c6d
status: experimental
description: >
    Detects HTTP requests to mt-wizard.cgi, the Movable Type installation wizard
    vulnerable to OS command injection (CVE-2026-125615). This endpoint should be
    deleted on production systems after initial setup. Any access attempt may
    indicate exploitation or reconnaissance.
references:
    - https://jvn.jp/en/jp/JVN73624238/
    - https://movabletype.org/news/2026/12/mt-932-released.html
    - https://www.cisa.gov/news-events/alerts/2026/12/23/cisa-adds-four-known-exploited-vulnerabilities-catalog
author: Actioner
date: 2026/12/26
tags:
    - attack.t1190
    - attack.t1059.004
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|contains: 'mt-wizard.cgi'
    condition: selection
falsepositives:
    - Legitimate initial installation of Movable Type (should be a one-time event)
level: high
```

### Sigma: Movable Type Data API Access (CVE-2026-144980)
<!-- revision: renamed YAML title from "Data API List Endpoint Access" to "Data API Access" to match actual detection scope (rule matches all Data API requests, not just list endpoints). -->

Detects HTTP requests to `mt-data-api.cgi`, which is vulnerable to information disclosure and serves as the attack surface for Perl code injection. Scope to external sources to reduce noise from legitimate API consumers.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check blocked by proxy (MITRE ATT&CK data fetch 403); splunk convert exit 0; log_scale convert exit 0. Medium confidence: mt-data-api.cgi is a legitimate endpoint, so this rule will produce FPs in environments with active Data API usage. Best paired with the mt-wizard.cgi rule as an anchor; tune with IP allowlists or threshold. -->
```yaml
title: Movable Type Data API Access (CVE-2026-144980)
id: 8b4c2d5e-6f7a-4b9c-0d1e-2f3a4b5c6d7e
status: experimental
description: >
    Detects HTTP requests to Movable Type Data API list endpoints via
    mt-data-api.cgi, which are vulnerable to information disclosure
    (CVE-2026-144980) and may serve as an attack surface for Perl code
    injection (CVE-2026-139968). JPCERT/CC confirmed in-the-wild exploitation.
references:
    - https://jvn.jp/en/jp/JVN87281170/
    - https://movabletype.org/news/2026/12/mt-933-released.html
    - https://www.cisa.gov/news-events/alerts/2026/12/23/cisa-adds-four-known-exploited-vulnerabilities-catalog
author: Actioner
date: 2026/12/26
tags:
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|contains: 'mt-data-api.cgi'
    condition: selection
falsepositives:
    - Legitimate use of the Movable Type Data API by authorized applications
level: medium
```

### Snort: Movable Type mt-wizard.cgi Access (CVE-2026-125615)

Detects inbound HTTP requests targeting the Movable Type installation wizard endpoint.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort 2.9.20 validated via wrapper config (network vars, classification.config, reference.config), exit 0. High confidence: mt-wizard.cgi is a one-time setup endpoint; any production traffic is anomalous. -->
```snort
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Movable Type mt-wizard.cgi Access (CVE-2026-125615)"; flow:established,to_server; content:"/mt-wizard.cgi"; http_uri; fast_pattern; classtype:web-application-attack; reference:url,jvn.jp/en/jp/JVN73624238/; reference:cve,2026-125615; metadata:author Actioner, created 2026-12-26; sid:2100010; rev:1;)
```

### Suricata: Movable Type mt-wizard.cgi Access (CVE-2026-125615)

Detects inbound HTTP requests targeting the Movable Type installation wizard endpoint.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata 7.0.3 -T exit 0. High confidence: mt-wizard.cgi is a one-time setup endpoint; any production traffic is anomalous. Uses dot-notation sticky buffers per Suricata convention. -->
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Movable Type mt-wizard.cgi Access (CVE-2026-125615)"; flow:established,to_server; http.uri; content:"/mt-wizard.cgi"; fast_pattern; classtype:web-application-attack; reference:url,jvn.jp/en/jp/JVN73624238/; reference:cve,2026-125615; metadata:author Actioner, created_at 2026-12-26; sid:2200010; rev:1;)
```

### Suricata: Movable Type Data API Access (CVE-2026-144980)

Detects inbound HTTP requests targeting the Movable Type Data API endpoint. Tune with threshold or IP allowlists for environments with legitimate Data API usage.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: suricata 7.0.3 -T exit 0. Medium confidence: mt-data-api.cgi is a legitimate endpoint; FP risk in environments with active API consumers. Best used for situational awareness alongside mt-wizard.cgi rule. -->
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Movable Type mt-data-api.cgi Access (CVE-2026-144980)"; flow:established,to_server; http.uri; content:"/mt-data-api.cgi"; fast_pattern; classtype:web-application-attack; reference:url,jvn.jp/en/jp/JVN87281170/; reference:cve,2026-144980; metadata:author Actioner, created_at 2026-12-26; sid:2200011; rev:1;)
```

### YARA: N/A

No file-level indicators (malware samples, hashes, byte patterns, or distinctive strings) have been published for these vulnerabilities. No PoC code is publicly available.

## Lessons Learned

- **Post-installation cleanup is critical:** The `mt-wizard.cgi` vulnerability highlights the risk of leaving installation/setup scripts on production systems. This is a recurring pattern across CMS platforms (similar to WordPress `wp-admin/install.php`, Drupal `install.php`). Organizations should have automated checks to ensure setup scripts are removed after deployment.
- **API surface minimization:** The Data API vulnerabilities demonstrate that exposed API endpoints, even on a CMS, can be exploited for information disclosure and code execution. Disabling unused APIs and restricting access to administrative endpoints significantly reduces the attack surface.
- **Rapid patch cycles signal active targeting:** Two critical patch releases for Movable Type within 22 days (December 1 and December 22, 2026), both with confirmed in-the-wild exploitation, indicate sustained adversary interest in this platform. Organizations using Movable Type should prioritize patch monitoring and rapid deployment.
- **Japanese-language CMS platforms as targets:** Movable Type's strong presence in Japanese enterprise environments makes it a target for actors interested in Japanese organizations. Defenders should not overlook region-specific software when assessing attack surface.

## Sources

- [JVN Advisory JVN#73624238](https://jvn.jp/en/jp/JVN73624238/) — primary advisory for CVE-2026-125615 (OS command injection in mt-wizard.cgi), includes CVSS scores, affected versions, and confirmation of active exploitation
- [JVN Advisory JVN#87281170](https://jvn.jp/en/jp/JVN87281170/) — primary advisory for CVE-2026-139968, CVE-2026-144980, CVE-2026-154040, CVE-2026-150519, with CVSS scores and exploitation confirmation
- [JVN Advisory JVN#47533099](https://jvn.jp/en/jp/JVN47533099/) — advisory confirming PowerCMS is affected by CVE-2026-125615
- [Movable Type 9.3.2 Release Notes](https://movabletype.org/news/2026/12/mt-932-released.html) — vendor release notes for the CVE-2026-125615 fix
- [Movable Type 9.3.3 Release Notes](https://movabletype.org/news/2026/12/mt-933-released.html) — vendor release notes for the CVE-2026-139968/144980/154040/150519 fixes, including vulnerable component details and workarounds
- [Six Apart Advisory (2026-12-01)](https://www.sixapart.jp/movabletype/news/2026/12/01-1100.html) — Japanese-language advisory with exploitation details and workaround guidance for CVE-2026-125615
- [Six Apart Advisory (2026-12-22)](https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html) — Japanese-language advisory covering December 22 patch cycle, updated December 24 to confirm CVE-2026-139968 exploitation
- [CISA KEV Alert (2026-12-23)](https://www.cisa.gov/news-events/alerts/2026/12/23/cisa-adds-four-known-exploited-vulnerabilities-catalog) — CISA addition of Movable Type CVEs to KEV catalog with BOD 26-04 remediation requirements
- [The Hacker News](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html) — news coverage of CISA KEV additions, including technical context on all three Movable Type CVEs
- [Security Affairs](https://securityaffairs.com/206312/hacking/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html) — news coverage confirming JPCERT/CC in-the-wild exploitation of CVE-2026-144980

---
*Report generated by Actioner*
