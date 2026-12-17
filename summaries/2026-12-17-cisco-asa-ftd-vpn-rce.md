# Cisco ASA/FTD CVSS 10.0 VPN RCE -- CVE-2026-131524

## Executive Summary

On December 16, 2026, Cisco publicly disclosed CVE-2026-131524, a critical (CVSS 10.0) heap-based buffer overflow in the VPN web server component of Cisco Secure Firewall ASA and Firewall Threat Defense (FTD) software. The vulnerability allows an unauthenticated, remote attacker to execute arbitrary code as root or crash the device via crafted HTTP requests. Cisco PSIRT confirmed active exploitation dating back to November 2026. CISA added the vulnerability to its Known Exploited Vulnerabilities (KEV) catalog on December 16, 2026, with a federal remediation deadline of December 19, 2026. No workarounds exist; patching is the only remediation. Cisco has published no IOCs, detection signatures, or threat actor attribution.

**Viability Gate Assessment:** PASS -- CVSS 10.0, confirmed active exploitation, CISA KEV listed, clear attack vector (unauthenticated HTTP to VPN web server), and concrete behavioral hunting indicators available. No public PoC or vendor-supplied IOCs exist, so detection rules are advisory-specific at behavioral/anomaly altitude rather than payload-specific.

---

## Vulnerability Details

| Field | Value |
|---|---|
| **CVE** | CVE-2026-131524 |
| **CVSS v3.1** | 10.0 (`AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`) |
| **CWE** | CWE-122 (Heap-based Buffer Overflow) |
| **Cisco Bug ID** | CSCwu17860 |
| **Advisory ID** | cisco-sa-asaftd-vpn-rce-r4rHZ4QV |
| **Affected Products** | Cisco Secure Firewall ASA Software (>= 9.16.1), Cisco Secure FTD Software (>= 7.0.0) |
| **Not Affected** | Cisco Secure Firewall Management Center (FMC), cloud-delivered firewall |
| **Exploitation** | Active since November 2026 (confirmed by Cisco PSIRT) |
| **CISA KEV** | Added December 16, 2026; federal due date December 19, 2026 |
| **Public PoC** | None as of December 17, 2026 |

### Technical Description

The vulnerability resides in the VPN web server shared by ASA and FTD. A heap-based buffer overflow is triggered by improper handling of an internal buffer when processing crafted HTTP requests. No authentication is required. The VPN web server is active when either of the following configurations is enabled:

- **SSL VPN:** `webvpn` block with `enable <interface_name>`
- **IKEv2 Remote Access VPN with client services:** `crypto ikev2 enable <interface_name> client-services port <port_numbers>`

Successful exploitation yields:
- Arbitrary code execution as root (full device compromise)
- Device crash/reload (denial of service) on failed exploitation attempts

### Companion Vulnerabilities (Same Advisory Wave)

| CVE | CVSS | Description |
|---|---|---|
| CVE-2026-131525 | 7.4 | Authentication bypass via stale handle from rejected login |
| CVE-2026-131526 | 6.8 | DoS blocking password/MFA challenge completion |
| CVE-2026-131527 | 6.8 | Session hijacking of in-progress authentication |
| CVE-2026-131529 | 5.3 | Takeover of pending VPN session |

The September 2026 hardening releases fix only CVE-2026-131524. The companion SSL VPN flaws require the December 2026 superset releases.

---

## Affected and Fixed Versions

### September 2026 Releases (CVE-2026-131524 RCE fix only)

| Branch | Fixed Version |
|---|---|
| ASA 9.16 | 9.16.4.103 |
| ASA 9.18 | 9.18.4.94 |
| ASA 9.20 | 9.20.4.49 |
| ASA 9.22 | 9.22.3.26 |
| ASA 9.23 | 9.23.1.47 |
| ASA 9.24 | 9.24.1.26 |
| FTD 7.0 | 7.0.10 |
| FTD 7.2 | 7.2.12 |
| FTD 7.4 | 7.4.8 |
| FTD 7.6 | 7.6.6 |
| FTD 7.7 | 7.7.13 |
| FTD 10.0 | 10.0.2 |
| FTD 10.1 | 10.1.0 |

### December 2026 Superset Releases (RCE + SSL VPN fixes)

| Branch | Fixed Version |
|---|---|
| ASA 9.20 | 9.20.4.54 |
| ASA 9.22 | 9.22.3.50 |
| ASA 9.24 | 9.24.10.3 |
| FTD 7.4 | 7.4.12-HZ-3 (7.4.13 planned January 2027) |
| FTD 7.6 | 7.6.10-ES-1 (7.6.11 planned January 2027) |
| FTD 10.1 | 10.1.1-F-2 / 10.1.1-E-1 |

**Note:** ASA 9.19 and FTD 7.3 have no listed fixed releases; migration required. Some interim hotfix builds remain affected (ASA 9.18.4.135, 9.20.4.235, 9.22.3.191, 9.23.1.195, 9.23.1.211, 9.24.1.155, 9.24.1.221). Verify with Cisco's Software Checker.

---

## Indicators of Compromise

**No vendor-published IOCs exist for CVE-2026-131524.** Cisco has not released IPs, domains, file hashes, payload signatures, or threat actor attribution. The following behavioral indicators are derived from hunting guidance across multiple sources:

### Behavioral / Forensic Indicators

| Indicator | Method | Priority |
|---|---|---|
| Unexplained device crashes/reloads | `show crashinfo`, `show failover history` | Critical |
| Unrecognized files on filesystem | `dir /recursive all-filesystems` | Critical |
| System image hash mismatch | `verify /sha-512 disk0:/<image>` vs Cisco published hash | Critical |
| Unexpected processes | `show kernel process detail` | High |
| Unauthorized local accounts | `show running-config \| include username` | High |
| Logging disabled or altered | `show running-config \| include logging` | High |
| Anomalous outbound connections from device | Upstream firewall/proxy logs | High |
| VPN sessions from unexpected sources | VPN session logs, RADIUS/LDAP logs | Medium |
| Gaps in syslog forwarding | SIEM-level heartbeat monitoring | Medium |

### Key Syslog Message IDs for Hunting

| Message ID | Meaning | Hunting Use |
|---|---|---|
| 302013 (with `identity`) | Connection to the firewall itself | Identify sources probing the device |
| 111008, 111010 | Command executed / user executed command | Track post-exploitation commands |
| 502101 | Local user created | Detect backdoor account creation |
| 502103 | Privilege level changed | Detect privilege escalation |

### Keyword Patterns for Log Correlation

**Restart/failover:** `Startup completed`, `Reload command executed`, `traceback`, `crashinfo`, `Switching to ACTIVE`, `Switching to STANDBY`, `Failover`

**Configuration tampering:** `username`, `aaa`, `logging`, `capture`, `webvpn`, `tunnel-group`, `access-list`, `crypto`, `copy`, `no logging`, `ssh`, `http server`

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Context |
|---|---|---|---|
| Initial Access | Exploit Public-Facing Application | T1190 | Heap overflow in VPN web server via crafted HTTP |
| Initial Access | External Remote Services | T1133 | Targeting SSL VPN / IKEv2 RA VPN endpoints |
| Execution | Command and Scripting Interpreter | T1059 | Post-exploitation command execution as root |
| Privilege Escalation | Exploitation for Privilege Escalation | T1068 | Achieving root from unauthenticated context |
| Defense Evasion | Impair Defenses: Disable or Modify Tools | T1562.001 | Disabling/modifying logging configuration |
| Persistence | Create Account: Local Account | T1136.001 | Creating backdoor accounts on compromised device |
| Persistence | Modify System Image | T1601 | Potential firmware-level persistence |
| Impact | Endpoint Denial of Service | T1499 | Device crash on exploitation attempt |
| Command and Control | Application Layer Protocol | T1071 | C2 from compromised device |
| Credential Access | Modify Authentication Process | T1556 | Leveraging companion SSL VPN auth bypass flaws |

---

## Exposure Verification Commands

```
! Check if SSL VPN is enabled
show running-config webvpn

! Check if IKEv2 client services are enabled
show running-config crypto ikev2 | include client-services

! Check for active SSL listeners
show asp table socket | include SSL

! Check running software version
show version | include Version

! Verify system image integrity
verify /sha-512 disk0:/<image_file>
```

---

## Forensic Triage Procedure

1. **Preserve evidence BEFORE upgrading/reloading** -- command output, crash files, running configuration, and centrally stored logs. A reload clears device memory.
2. Run `show crashinfo`, `show failover history`, `show kernel process detail`, `show checkheaps`, `show software authenticity running`.
3. Verify system image hash against Cisco's published values.
4. Review running configuration for unauthorized changes (new users, modified ACLs, disabled logging, new VPN profiles, capture sessions).
5. Check centralized syslog for gaps, deletions, or volume drops.
6. Review outbound connections from the device to identify potential C2.
7. If compromise confirmed: open Cisco TAC case, factory-reset device, rebuild from known-good configuration.
8. **Rotate all secrets:** local passwords, pre-shared keys, LDAP/RADIUS bind credentials, certificates and private keys, SNMP community strings.

---

## Detection Rules

### Sigma Rules

#### 1. Unexpected Device Reload/Crash Detection
- **File:** `rules/sigma/2026-12-17-cisco-asa-ftd-vpn-rce-unexpected-reload.yml`
- **Compile Status:** PASS (sigma check: 0 errors, 0 issues; converts to Splunk and LogScale)
- **Confidence:** Medium -- behavioral indicator; failed exploitation causes crashes, but legitimate events also trigger reloads
- **Logic:** Monitors for syslog messages indicating device restarts, tracebacks, crashinfo events, and unplanned failovers

#### 2. Suspicious Configuration Changes
- **File:** `rules/sigma/2026-12-17-cisco-asa-ftd-vpn-rce-config-change.yml`
- **Compile Status:** PASS (sigma check: 0 errors, 0 issues; converts to Splunk and LogScale)
- **Confidence:** Medium-High -- post-exploitation indicator; tracks new user creation (502101), privilege changes (502103), and security-relevant commands (111008/111010)
- **Logic:** Correlates syslog message IDs for account creation, privilege escalation, and configuration commands that modify security posture

#### 3. Syslog Logging Disruption
- **File:** `rules/sigma/2026-12-17-cisco-asa-ftd-vpn-rce-logging-gap.yml`
- **Compile Status:** PASS (sigma check: 0 errors, 0 issues; converts to Splunk and LogScale)
- **Confidence:** Medium -- anti-forensic behavior; root-level access enables logging suppression
- **Logic:** Detects commands that disable or clear logging on the device

#### 4. Anomalous Outbound Connections
- **File:** `rules/sigma/2026-12-17-cisco-asa-ftd-vpn-rce-outbound-connection.yml`
- **Compile Status:** PASS (sigma check: 0 errors, 0 issues; converts to Splunk and LogScale)
- **Confidence:** Medium -- post-exploitation C2 indicator; filters out known legitimate services (DNS, NTP, syslog, RADIUS, LDAP, TACACS+)
- **Logic:** Monitors message ID 302013 (identity connections) for device-originated traffic to unexpected destinations

### Snort Rules

**File:** `rules/snort/2026-12-17-cisco-asa-ftd-vpn-rce.rules`
**Compile Status:** PASS (Snort 2.9.20 validation successful)

| SID | Description | Confidence |
|---|---|---|
| 2100101 | Oversized HTTP POST to CSCOE VPN portal (Content-Length > 65535) | Medium -- heap overflow may require large payloads; no confirmed threshold |
| 2100102 | Oversized HTTP POST to WebVPN login endpoint | Medium -- same rationale as above for /+webvpn+/ path |
| 2100103 | Rapid request burst to CSCOE endpoints (20+ in 10 seconds) | Low-Medium -- generic rate anomaly; may indicate scanning or crash-based probing |
| 2100104 | Anomalously long URI (>2048 bytes) to VPN endpoint | Medium -- heap spray/overflow trigger often uses oversized inputs |

### Suricata Rules

**File:** `rules/suricata/2026-12-17-cisco-asa-ftd-vpn-rce.rules`
**Compile Status:** PASS (Suricata 7.0.3 validation successful)

| SID | Description | Confidence |
|---|---|---|
| 2200101 | Oversized HTTP POST body to CSCOE VPN endpoint | Medium -- leverages Suricata HTTP parser for body inspection |
| 2200102 | Oversized HTTP POST body to WebVPN endpoint | Medium -- same for /+webvpn+/ path |
| 2200103 | Rapid request burst to CSCOE endpoints | Low-Medium -- threshold-based anomaly detection |
| 2200104 | Long URI (>2048 bytes) to VPN endpoint | Medium -- URI length anomaly targeting heap overflow |
| 2200105 | Oversized cookie to VPN endpoint with webvpn token | Medium -- cookie-based overflow vector |

### YARA Rules

**Not applicable.** No file-level indicators (malware samples, web shells, implant hashes) have been published by Cisco or any public source for CVE-2026-131524. If file-level IOCs emerge, YARA rules should be developed targeting any on-device implants or modified system images.

---

## Recommendations

1. **Immediate Patching:** Apply the December 2026 superset releases to address both CVE-2026-131524 and the four companion SSL VPN vulnerabilities. The September releases only fix the RCE.
2. **Forensic Triage First:** Per CISA BOD 26-04, perform forensic triage on any device that ran an affected release with VPN enabled BEFORE patching. Patching removes the vulnerability but does not evict an existing compromise.
3. **Assume Compromise:** Treat every unpatched, internet-facing ASA/FTD with SSL VPN or IKEv2 client services enabled as potentially compromised from November 2026 onward.
4. **Rotate All Secrets:** After patching or rebuilding, rotate all credentials the device had access to: local accounts, pre-shared keys, LDAP/RADIUS bind passwords, certificates, private keys, and SNMP strings.
5. **Deploy Detection Rules:** Implement the Sigma, Snort, and Suricata rules provided above. Focus on the behavioral Sigma rules for SIEM-level hunting.
6. **Centralize Logging:** Ensure ASA/FTD syslog is forwarded to an immutable, centralized logging platform. Alert on logging gaps.
7. **Monitor for Updates:** No public PoC or vendor IOCs exist yet. As these emerge, update network detection rules with payload-specific signatures.

---

## References

- Cisco Advisory: [cisco-sa-asaftd-vpn-rce-r4rHZ4QV](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV)
- CERT-EU Advisory 2026-028: [https://cert.europa.eu/publications/security-advisories/2026-028/](https://cert.europa.eu/publications/security-advisories/2026-028/)
- Rapid7 ETR: [CVE-2026-131524 Critical RCE Vulnerability in Cisco ASA and FTD](https://www.rapid7.com/blog/post/etr-cve-2026-131524-critical-rce-vulnerability-in-cisco-asa-and-ftd/)
- The Hacker News: [Cisco Discloses Actively Exploited CVSS 10.0 VPN RCE Flaw](https://thehackernews.com/2026/12/cisco-discloses-actively-exploited-cvss.html)
- Zero Hunt: [Cisco ASA/FTD CVE-2026-131524: CVSS 10.0 VPN RCE](https://zerohunt.ai/blog/cisco-asa-ftd-cve-2026-131524-vpn-web-rce/)
- Threat Defence: [CVE-2026-131524 Patching and Hunting](https://threatdefence.com/article/cisco-asa-ftd-cve-2026-131524-vpn-rce-patching-hunting)
- Triskele Labs: [CVE-2026-131524 Under Active Exploitation](https://www.triskelelabs.com/resources/cisco-asa-and-ftd-vpn-web-server-remote-code-execution-cve-2026-131524-under-active-exploitation)

---

*Report generated: 2026-12-17 | Author: Actioner | Classification: TLP:CLEAR*
