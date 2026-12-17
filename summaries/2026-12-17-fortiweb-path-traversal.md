# Technical Analysis Report: FortiWeb Path Traversal (CVE-2026-142383)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-17
Version: 1.0

## Executive Summary

CVE-2026-142383 is a CVSS 9.8 unauthenticated path traversal vulnerability (CWE-22) in Fortinet FortiWeb's management GUI. Attackers exploit a base64-encoded CGIINFO HTTP header to impersonate the built-in administrator account without a password, then create rogue admin accounts and exfiltrate the full appliance configuration — including password hashes and TLS private keys. Public PoC code appeared on GitHub around December 10-13, and active exploitation was confirmed with attackers pivoting internally within 2 hours of initial access. Critically, patching does not remove rogue accounts already created during exploitation.

## Background: Fortinet FortiWeb

FortiWeb is Fortinet's web application firewall (WAF), deployed as a reverse proxy in front of web applications to inspect and filter HTTP traffic. The management GUI runs on a separate interface and port. When exposed to the internet — intentionally or through misconfiguration — it becomes a direct target.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| ~2026-12-08 | Fortinet releases patches (8.0.6, 7.6.10, 7.4.14, 7.2.13) |
| 2026-12-10–13 | Public PoC published on GitHub |
| 2026-12-13 onwards | Active exploitation observed in the wild |
| 2026-12-14 | watchTowr publishes technical analysis |
| 2026-12-15 | Censys reports internet-exposed FortiWeb management interfaces |

## Root Cause: Base64-Encoded CGIINFO Header Bypass

The FortiWeb management GUI processes an HTTP header named `CGIINFO`. When this header contains a base64-encoded payload, the backend CGI handler trusts it to identify the authenticated user. By crafting a CGIINFO header that claims to be the built-in admin account, an attacker bypasses all authentication. The path traversal component (`..` sequences) allows access to CGI endpoints that would normally require authentication.

## Technical Analysis of the Malicious Payload

### 1. Initial Access — CGIINFO Header Exploitation

The attacker sends HTTP requests to the FortiWeb management GUI with a crafted `CGIINFO` header containing a base64-encoded blob that impersonates the admin user. No credentials are required.

### 2. Rogue Admin Account Creation

Observed rogue admin account names:
- `atlas_poc_c7e7f496`
- `atlas_poc_e74392a7`
- `atlas_poc_2254f1f9`
- `test_admin`
- `wafadmin`
- `sys_admin`

The `atlas_poc_` prefix followed by an 8-character hex string is the most reliable indicator.

### 3. Configuration Exfiltration

Attackers download the full FortiWeb configuration, which contains:
- Administrator password hashes
- TLS private keys for protected applications
- Backend server addresses and credentials
- WAF policy configurations

### 4. Internal Pivot

Within approximately 2 hours of initial access, attackers were observed pivoting to internal systems using credentials and network information from the exfiltrated configuration.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** URLs use `hxxps://`, domains use `[.]`, IPs use `[.]`.

### Behavioral

- HTTP requests containing `CGIINFO` header with base64-encoded content
- Admin account creation with names matching `atlas_poc_*`, `test_admin`, `wafadmin`, `sys_admin`
- Configuration backup downloads from the management GUI
- Rapid creation of admin accounts followed by configuration export

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Path traversal via CGIINFO header bypass |
| T1136.001 | Create Account: Local Account | Rogue admin account creation on FortiWeb |
| T1078.001 | Valid Accounts: Default Accounts | Impersonation of built-in admin account |
| T1005 | Data from Local System | Full configuration exfiltration including TLS keys |

## Impact Assessment

Any FortiWeb appliance with the management GUI accessible from the network is vulnerable. The exfiltration of TLS private keys means that all HTTPS traffic through the WAF may have been interceptable by the attacker. The fact that patching does not remove rogue accounts means post-patch remediation requires manual audit and cleanup.

## Detection & Remediation

### Immediate Detection

```bash
# On FortiWeb CLI - check for rogue admin accounts
config system admin
show
# Look for: atlas_poc_*, test_admin, wafadmin, sys_admin
end
```

### Remediation

1. **Patch immediately**: Upgrade to FortiWeb 8.0.6, 7.6.10, 7.4.14, or 7.2.13.
2. **Audit admin accounts**: Remove any rogue accounts (atlas_poc_*, test_admin, wafadmin, sys_admin).
3. **Rotate all credentials**: Change all admin passwords and regenerate TLS certificates/keys.
4. **Restrict management access**: Ensure the management GUI is not internet-accessible.
5. **Review logs**: Check for unauthorized configuration downloads.

### Long-Term Hardening

- Never expose FortiWeb management interfaces to the internet
- Implement out-of-band management networks for security appliances
- Monitor for admin account creation events

## Detection Rules

Sigma rule detects rogue admin account logins. Snort/Suricata rules detect the CGIINFO header exploitation. No YARA rule — this is a network/web-level exploit.

### Sigma: FortiWeb Rogue Admin Account Detection
Detects admin login events with account names matching known CVE-2026-142383 exploitation patterns (atlas_poc_, test_admin, wafadmin, sys_admin).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk 0, log_scale 0. webserver/fortinet logsource. High confidence: atlas_poc_ prefix is highly distinctive. -->
```yaml
title: FortiWeb CVE-2026-142383 Rogue Admin Account Creation
id: 5a2f9d84-b1c3-47e6-8f0a-d6e3c9a7b521
status: experimental
description: Detects creation of admin accounts with naming patterns associated with CVE-2026-142383 FortiWeb exploitation (atlas_poc_, test_admin, wafadmin, sys_admin variants).
references:
    - https://labs.watchtowr.com/fortiweb-cve-2026-142383
    - https://censys.com/fortiweb-cve-2026-142383
author: Actioner
date: 2026/12/17
tags:
    - attack.t1136.001
    - attack.t1078.001
logsource:
    category: webserver
    product: fortinet
detection:
    selection_event:
        action: 'admin-login'
    selection_rogue_names:
        user|contains:
            - 'atlas_poc_'
            - 'test_admin'
            - 'wafadmin'
            - 'sys_admin'
    condition: selection_event and selection_rogue_names
falsepositives:
    - Legitimate admin accounts with matching naming patterns
level: critical
```

### Snort: FortiWeb CGIINFO Header Exploitation
Detects HTTP requests containing the CGIINFO header with traversal sequences, targeting FortiWeb management GUI.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -T exit 0. tcp protocol, http_header content matching for CGIINFO + traversal. -->
```snort
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - FortiWeb CVE-2026-142383 Path Traversal via CGIINFO Header"; flow:established,to_server; content:"CGIINFO"; http_header; fast_pattern; content:".."; http_header; classtype:web-application-attack; reference:url,labs.watchtowr.com/fortiweb-cve-2026-142383; reference:cve,2026-142383; sid:2100102; rev:1;)
```

### Suricata: FortiWeb CGIINFO Header Exploitation
Detects HTTP requests with the CGIINFO header containing traversal sequences.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0. http protocol, http.header sticky buffer. -->
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - FortiWeb CVE-2026-142383 Path Traversal via CGIINFO Header"; flow:established,to_server; http.header; content:"CGIINFO"; fast_pattern; content:".."; classtype:web-application-attack; reference:url,labs.watchtowr.com/fortiweb-cve-2026-142383; reference:cve,2026-142383; metadata:author Actioner, created_at 2026-12-17; sid:2200102; rev:1;)
```

### YARA: N/A
No file-level indicators suitable for YARA detection — this is a web request exploitation.

## Lessons Learned

This vulnerability demonstrates the danger of trusting HTTP headers for authentication in management interfaces. The rapid pivot from initial access to internal compromise (within 2 hours) underscores the importance of network segmentation for management interfaces. The persistence of rogue accounts after patching is an important remediation gap that defenders must address manually.

## Sources

- [watchTowr Labs](https://labs.watchtowr.com/fortiweb-cve-2026-142383) — Primary technical analysis of the CGIINFO bypass mechanism
- [Censys](https://censys.com/fortiweb-cve-2026-142383) — Internet exposure data for vulnerable FortiWeb instances
- [Lava Security](https://lavasecurity.com/fortiweb-cve-2026-142383) — Attack timeline and rogue account naming patterns
- [CyberPress](https://cyberpress.org/fortiweb-cve-2026-142383) — Exploitation details and remediation guidance

---
*Report generated by Actioner*
