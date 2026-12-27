# Technical Analysis Report: OpenWrt uhttpd Pre-Auth Heap Corruption Root RCE -- GHSA-788h-w5m4-j5xv (2026-12-27)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-27
Version: 2.0

## Executive Summary

A critical unauthenticated heap corruption vulnerability (GHSA-788h-w5m4-j5xv, CVSS 9.8) in OpenWrt's uhttpd web server allows remote code execution as root. The flaw resides in the `list` method of the `/ubus` JSON-RPC endpoint provided by the `uhttpd-mod-ubus` module, which the LuCI web interface enables by default. An attacker who can reach the HTTP or HTTPS listener can trigger the vulnerability without any credentials by sending a crafted `list` request containing many repeated object paths. This inflates the internal response buffer to its 16 MiB limit, at which point an unchecked `blobmsg_open_table()` failure causes an out-of-bounds write that corrupts heap metadata. The vulnerability has existed in the uhttpd codebase since 2013 -- roughly 13 years -- and affects all OpenWrt releases shipping `uhttpd-mod-ubus`.

Security researcher jro-calif (with sponsorship from thaidn) demonstrated root command execution on OpenWrt 25.12.6 for the `armsr/armv8` architecture. While the exploit depends on build-specific heap layout, the advisory states all builds and architectures should be considered exploitable. OpenWrt released version 25.12.7 on December 20, 2026 to address this and two related uhttpd flaws. No CVE has been assigned; the identifier is the GitHub Security Advisory GHSA-788h-w5m4-j5xv. No public exploit code or in-the-wild exploitation has been reported, and the vulnerability is not in CISA KEV. The default firewall blocks WAN access to uhttpd, limiting the attack surface to the LAN, guest networks, VPNs, or misconfigured port forwards.

## Background: OpenWrt and uhttpd

OpenWrt is an open-source Linux-based firmware for consumer and enterprise network routers, access points, and embedded devices. It is widely deployed in both home networks and enterprise edge infrastructure. The uhttpd web server is the default HTTP/HTTPS server bundled with OpenWrt, primarily serving as the backend for the LuCI administrative web interface. The `uhttpd-mod-ubus` module provides a JSON-RPC bridge at the `/ubus` endpoint, allowing LuCI (and any HTTP client) to call system services through OpenWrt's ubus inter-process communication bus. The `list` method on this endpoint enumerates registered ubus objects and their method signatures. Critically, the `list` method requires no authentication -- it responds to any client that can reach the endpoint.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| ~2013 | Vulnerable code introduced in uhttpd (ubus list handler without return value checks) |
| 2026-11-05 | Fix committed to uhttpd repository (commit 93b05e0b65d91c23c5aa8fdde378df1f174ec71d) |
| 2026-11-06 | OpenWrt snapshot builds begin including the fix |
| 2026-12-13 | GHSA-788h-w5m4-j5xv published on GitHub by OpenWrt maintainer hauke |
| 2026-12-20 | OpenWrt 25.12.7 released with the fix and two additional uhttpd security patches |
| 2026-12-21 | oss-security mailing list post detailing all 25.12.7 security fixes |
| 2026-12-22 | The Hacker News and multiple security outlets publish coverage |

## Root Cause: Unchecked Return Value in ubus List Handler (CWE-252, CWE-787)

The vulnerability stems from the function `uh_ubus_list_cb()` in uhttpd's ubus module. When processing a `list` request, this function builds a response by iterating over each registered ubus object and opening a nested blob message table for its method signatures using `blobmsg_open_table()`. The libubox blob format stores attribute lengths in 24 bits, capping the maximum response buffer at approximately 16 MiB.

The critical defect: `uh_ubus_list_cb()` never checked the return value of `blobmsg_open_table()`. When the response buffer was full (at the 16 MiB limit), `blobmsg_open_table()` returned NULL. The code then passed this NULL value to the corresponding close function, which interpreted it as a buffer offset and performed an out-of-bounds write, corrupting adjacent heap metadata.

An attacker triggers this by sending a JSON-RPC `list` request with the same object path repeated many times in the `params` array (e.g., `"params":["*","*","*",...]`). Each repetition causes the full set of registered object signatures to be appended to the response buffer, rapidly growing it toward the 16 MiB limit. Prior to the fix, there was no deduplication, no path count limit, and no response size cap, allowing unbounded growth.

## Technical Analysis of the Malicious Payload

### 1. Initial Access -- Unauthenticated JSON-RPC Request

The attacker sends an HTTP POST to the `/ubus` endpoint on the target OpenWrt device (port 80 or 443 by default). The request body is a JSON-RPC payload with:
- `"method": "list"` -- the unauthenticated enumeration method
- `"params"` array containing the wildcard path `"*"` repeated hundreds or thousands of times

No session token, cookie, or credentials are required. The `/ubus` endpoint processes the `list` method before any authentication check.

### 2. Heap Corruption via Response Buffer Overflow

Each wildcard entry triggers a full enumeration of all registered ubus objects and their method signatures. With each repetition, the response buffer grows by the full size of the object registry. When the buffer approaches 16 MiB:

1. `blobmsg_open_table()` fails and returns NULL
2. The code proceeds to `blobmsg_close_table()` with the NULL pointer
3. The close function uses the NULL value as an offset into the buffer, writing table-closing metadata outside the allocated region
4. This corrupts heap management structures (allocator metadata)

### 3. Code Execution as Root

The heap corruption allows the attacker to gain control of program execution. The researcher demonstrated arbitrary command execution as root on OpenWrt 25.12.6 for the `armsr/armv8` architecture. Because uhttpd runs as root, any code execution achieved through the heap corruption operates with full root privileges. The advisory notes that the specific exploit technique depends on the target build's heap layout, but all vulnerable builds should be treated as exploitable.

### 4. Post-Exploitation Implications

With root access on an OpenWrt device, an attacker can:
- Intercept, redirect, or modify all network traffic traversing the router
- Install persistent backdoors or modify firmware
- Pivot to other devices on internal network segments
- Exfiltrate credentials, DNS queries, and plaintext traffic
- Modify firewall rules to allow further attacks
- Disable logging to cover tracks

## Indicators of Compromise (IOCs)

<!-- revision: defanging convention block minimized -- no network IOCs (domains, IPs, URLs) exist for this vulnerability -->
> **Note:** No network-level IOCs (C2 domains, attacker IPs, malicious URLs) are associated with this vulnerability. All indicators below are software-version, endpoint, and behavioral artifacts.

### Software / Package Level

| Component | Vulnerable Version | Patched Version | Description |
|-----------|--------------------|-----------------|-------------|
| uhttpd | < 2026.11.05~93b05e0b | >= 2026.11.05~93b05e0b | Heap corruption in ubus list handler |
| uhttpd-mod-ubus | < 2026.11.05~93b05e0b | >= 2026.11.05~93b05e0b | Provides vulnerable `/ubus` endpoint |
| OpenWrt | All releases through 25.12.6 | 25.12.7+ | Firmware-level fix |

### Network Indicators

| Type | Value | Context |
|------|-------|---------|
| Endpoint | `/ubus` | Vulnerable JSON-RPC endpoint (default uhttpd configuration) |
| JSON-RPC Method | `list` | Unauthenticated method used to trigger the overflow |
| Payload Pattern | `"params":["*","*","*",...]` | Repeated wildcard paths in params array |
| Ports | TCP 80, 443 | Default uhttpd listen ports |

### Host-Level Indicators

| Type | Indicator | Context |
|------|-----------|---------|
| Log Pattern | `uhttpd` + `segfault` in syslog/dmesg | uhttpd crash from heap corruption |
| Log Pattern | `uhttpd` + `fatal signal` in syslog/dmesg | uhttpd killed by signal |
| Process Behavior | Unexpected uhttpd restarts | Process crash and automatic restart |
| Config File | `/etc/config/uhttpd` with `ubus_prefix` option | Confirms `/ubus` endpoint is enabled |
| Patched Response | HTTP 500 "Response Too Large" on oversized list | Blocked exploitation attempt on patched systems |
| Patched Response | JSON-RPC error `-32603` on oversized list | Blocked exploitation attempt on patched systems |

### Behavioral Indicators

- HTTP POST requests to `/ubus` with abnormally large request bodies containing the JSON-RPC `list` method
- Multiple consecutive `"*"` entries in the `params` array of a `/ubus` JSON-RPC request (normal LuCI requests use a single path)
- uhttpd process crashes followed by immediate restarts (watchdog recovery)
- Unexpected child processes spawned by uhttpd (post-exploitation command execution)

**Note:** No file hashes, C2 domains, or attacker infrastructure IOCs are available -- no public exploit code or in-the-wild campaigns have been documented.

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Unauthenticated exploitation of the uhttpd `/ubus` JSON-RPC endpoint reachable from the network |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Demonstrated arbitrary command execution as root on the OpenWrt device via heap corruption |
<!-- revision: T1068 removed -- this is not privilege escalation from an existing foothold; uhttpd already runs as root, so T1190 covers the initial access and T1059.004 covers the execution outcome -->

## Impact Assessment

**Breadth:** OpenWrt is the most widely deployed open-source router firmware, running on thousands of device models across home networks, small businesses, ISPs, and enterprise edge deployments. Every release since 2013 shipping `uhttpd-mod-ubus` (the default for any device running LuCI) is affected. The 24.10 and older release branches are end-of-life and will not receive patches.

**Depth:** Complete device compromise -- unauthenticated root shell. The attacker gains full control of the network gateway, enabling traffic interception, DNS manipulation, lateral movement, and persistent access to all devices behind the router.

**Stealth:** The default firewall blocks WAN access to uhttpd, requiring LAN-segment or VPN access for exploitation in default configurations. However, routers with WAN management enabled, port forwards to the web interface, or guest/IoT network segments that can reach the management interface are directly exposed. The attack leaves minimal forensic evidence on resource-constrained embedded devices that often lack persistent logging.

**Exploitation status:** No public exploit code, no in-the-wild exploitation reported, not in CISA KEV as of December 22, 2026. However, the vulnerability details are well-documented in the advisory and fix commit, and a working proof of concept was demonstrated to the project. The advisory notes the report "was submitted with AI assistance."

## Detection & Remediation

### Immediate Detection

**Check firmware version:**
```bash
# On the OpenWrt device
cat /etc/openwrt_release
# Vulnerable if r_release < 25.12.7
```

**Check uhttpd package version:**
```bash
# APK-based (25.12+)
apk info -v uhttpd uhttpd-mod-ubus
# opkg-based (older releases)
opkg list-installed | grep uhttpd
# Vulnerable if version < 2026.11.05~93b05e0b
```

**Check if /ubus endpoint is enabled:**
```bash
uci get uhttpd.main.ubus_prefix
# Output of "/ubus" means the endpoint is active
```

**Search for crash evidence:**
```bash
logread | grep -i -E 'uhttpd|segfault|fatal signal'
dmesg | grep -i -E 'uhttpd|blob_nest_end'
```

**Check exposure from untrusted networks:**
```bash
netstat -ltn | grep -E ':80|:443'
# Verify listen addresses are not 0.0.0.0 (all interfaces)
```

### Remediation

1. **Upgrade to OpenWrt 25.12.7** using `owut upgrade` or a sysupgrade image. Back up configuration first.
2. For custom builds, update the uhttpd package to `2026.11.05~93b05e0b` or later: `apk update && apk upgrade uhttpd uhttpd-mod-ubus`
3. Devices on 24.10 or older branches must perform a full upgrade to the 25.12 branch, as no backport is planned.

### Long-Term Hardening

- **Restrict management interface access:** Bind `listen_http` and `listen_https` to a dedicated management address or VLAN, not `0.0.0.0`.
- **Firewall the web interface:** Ensure firewall rules block HTTP/HTTPS access from WAN, guest, and IoT zones to the router's management ports.
- **Disable uhttpd if unneeded:** Manage the device via SSH (`/etc/init.d/uhttpd stop && /etc/init.d/uhttpd disable`).
- **Remove ubus_prefix as a stopgap:** Removing the `ubus_prefix` option from `/etc/config/uhttpd` disables `/ubus`, but this breaks LuCI entirely.
- **Monitor for uhttpd crashes:** Forward syslog from OpenWrt devices to a central log collector and alert on uhttpd segfaults or unexpected restarts.

## Detection Rules

These detections target the specific exploitation artifacts of GHSA-788h-w5m4-j5xv: the repeated-wildcard `list` request pattern and uhttpd crash indicators. PoC/advisory-specific altitude (default); strict leniency. Sigma rules convert to Splunk and CrowdStrike LogScale. Network rules (Suricata/Snort) match the HTTP exploitation traffic on the wire. Note: compiles does not equal fires -- verify in your log pipeline against OpenWrt syslog forwarding or inline network inspection in front of management interfaces.

### Sigma: OpenWrt uhttpd Process Crash Detection

Detects uhttpd segmentation faults or fatal signals in Linux syslog, which are the most visible host-side artifact of heap corruption exploitation.
<!-- revision: removed attack.t1059.004 tag (crash does not evidence command execution); lowered level from high to medium (benign OOM/kernel crashes possible) -->
**Status:** compile ✅ (Splunk/LogScale convert OK; `sigma check` failed on MITRE ATT&CK data fetch, not syntax) · confidence: medium
<!-- audit: sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Keys on Message field containing both 'uhttpd' and 'segfault' or 'fatal signal'. Confidence medium: uhttpd may crash for non-exploitation reasons on resource-constrained devices (OOM, kernel bugs). Evasion: attacker may achieve exploitation without crashing uhttpd if heap layout is favorable. Requires syslog forwarding from OpenWrt devices to SIEM. -->
```yaml
title: OpenWrt uhttpd Process Crash - Potential GHSA-788h-w5m4-j5xv Exploitation
id: d7e3a1f5-9b4c-4a86-8d2e-5f1c7e3b6a09
status: experimental
description: |
    Detects uhttpd process segmentation fault or fatal signal on OpenWrt devices via syslog.
    Unexpected uhttpd crashes may indicate exploitation of the heap corruption vulnerability
    in the ubus list method (GHSA-788h-w5m4-j5xv, CVSS 9.8). The vulnerability allows an
    unauthenticated attacker to corrupt heap memory by sending a crafted JSON-RPC list request
    to the /ubus endpoint, potentially resulting in root code execution.
references:
    - https://github.com/openwrt/uhttpd/security/advisories/GHSA-788h-w5m4-j5xv
    - https://thehackernews.com/2026/12/openwrt-patches-13-year-old-router-web.html
author: Actioner
date: 2026/12/27
tags:
    - attack.t1190
logsource:
    product: linux
    service: syslog
detection:
    selection_segfault:
        Message|contains|all:
            - 'uhttpd'
            - 'segfault'
    selection_fatal:
        Message|contains|all:
            - 'uhttpd'
            - 'fatal signal'
    condition: selection_segfault or selection_fatal
falsepositives:
    - Legitimate uhttpd crashes due to memory exhaustion or other software bugs on resource-constrained devices
level: medium
```

<!-- revision: Sigma rule "Suspicious POST to OpenWrt ubus Endpoint with Server Error" (id: e8f4b2d6-0c5a-4f3b-9e6d-3a8c0b1d5e17) DROPPED -- too generic for specific altitude (POST + 5xx matches any ubus hiccup), proxy logsource is vanishingly rare for OpenWrt deployments, filter_error naming convention issue -->

### Suricata: OpenWrt uhttpd ubus List Heap Corruption Attempt

Detects HTTP POST requests to `/ubus` containing a JSON-RPC `list` method with five or more consecutive wildcard `"*"` entries in the params array -- the distinctive exploitation pattern for GHSA-788h-w5m4-j5xv. Normal LuCI requests send a single path entry.
<!-- revision: changed source from $EXTERNAL_NET to any -- LAN is the primary attack vector (default firewall blocks WAN); $EXTERNAL_NET misses same-subnet attacks -->
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0 "Configuration provided was successfully loaded." Content match |22 2a 22 2c 22 2a 22 2c 22 2a 22 2c 22 2a 22 2c 22 2a 22| decodes to "*","*","*","*","*" (5 consecutive wildcard entries). Legitimate LuCI traffic uses single-path list requests. FP risk minimal: 5+ consecutive wildcard entries in a /ubus POST is not generated by any known legitimate client. Evasion: JSON whitespace between entries (spaces after commas) would bypass the content match; attacker could use specific object paths instead of wildcards. Rule assumes compact JSON (no whitespace), which is the standard output of exploit tooling. -->
```suricata
alert http any any -> $HOME_NET any (msg:"Actioner - OpenWrt uhttpd ubus List Heap Corruption Attempt (GHSA-788h-w5m4-j5xv)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/ubus"; http.request_body; content:"|22|list|22|"; content:"|22 2a 22 2c 22 2a 22 2c 22 2a 22 2c 22 2a 22 2c 22 2a 22|"; sid:2200001; rev:1; classtype:attempted-admin; reference:url,github.com/openwrt/uhttpd/security/advisories/GHSA-788h-w5m4-j5xv; metadata:author Actioner, created_at 2026_12_27;)
```

### Snort: OpenWrt uhttpd ubus List Heap Corruption Attempt

Snort 2 equivalent of the Suricata rule above, detecting the same repeated-wildcard `list` request pattern.
<!-- revision: changed source from $EXTERNAL_NET to any -- LAN is the primary attack vector (default firewall blocks WAN); $EXTERNAL_NET misses same-subnet attacks -->
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -T exit 0 "Snort successfully validated the configuration!" via include in snort.conf. Uses http_method, http_uri, http_client_body modifiers (Snort 2 syntax). Same detection logic and evasion considerations as the Suricata rule. -->
```snort
alert tcp any any -> $HOME_NET $HTTP_PORTS (msg:"OpenWrt uhttpd ubus List Heap Corruption Attempt (GHSA-788h-w5m4-j5xv)"; flow:established,to_server; content:"POST"; http_method; content:"/ubus"; http_uri; content:"|22|list|22|"; http_client_body; content:"|22 2a 22 2c 22 2a 22 2c 22 2a 22 2c 22 2a 22 2c 22 2a 22|"; http_client_body; sid:2100001; rev:1; classtype:attempted-admin; reference:url,github.com/openwrt/uhttpd/security/advisories/GHSA-788h-w5m4-j5xv;)
```

### YARA: N/A

No file-level indicators suitable for YARA detection. The exploitation chain is entirely network-based (HTTP POST with crafted JSON-RPC payload) with no dropped malware artifacts, file signatures, or on-disk payloads published.

## Sources

- [GitHub Advisory GHSA-788h-w5m4-j5xv](https://github.com/openwrt/uhttpd/security/advisories/GHSA-788h-w5m4-j5xv) -- primary advisory from OpenWrt with technical details, affected/patched versions, timeline, and credits
- [The Hacker News - OpenWrt Patches 13-Year-Old Router Web Interface Flaw](https://thehackernews.com/2026/12/openwrt-patches-13-year-old-router-web.html) -- news coverage with attack summary and mitigation guidance
- [ThreatLandscape.io - OpenWrt uhttpd Unauthenticated Root RCE](https://threatlandscape.io/blog/openwrt-uhttpd-unauthenticated-root-rce-ghsa-788h-w5m4-j5xv) -- detailed technical analysis of the vulnerability mechanism
- [Ostorlab Blog - OpenWrt uhttpd Root RCE via ubus List](https://blog.ostorlab.co/openwrt-uhttpd-ubus-list-rce-ghsa-788h-w5m4-j5xv.html) -- comprehensive technical writeup with fix details, detection guidance, and exposure conditions
- [hol.org - OpenWrt uhttpd ubus Root RCE](https://hol.org/blog/openwrt-uhttpd-ubus-root-rce) -- vulnerability overview and version-checking instructions
- [ForeThreat - OpenWrt uhttpd Unauthenticated RCE](https://forethreat.com/news/openwrt-uhttpd-unauthenticated-rce-dec-2026/) -- news coverage with CVE status and mitigation
- [BeyondMachines - OpenWrt Patches Critical uhttpd Flaw](https://beyondmachines.net/event_details/openwrt-patches-critical-uhttpd-flaw-allowing-root-remote-code-execution-i-q-w-w-m) -- news coverage with affected version matrix
- [oss-security Mailing List - OpenWrt 25.12.7 Security Fixes](https://openwall.com/lists/oss-security/2026/12/21/1) -- full list of security fixes in the 25.12.7 release

---
*Report generated by Actioner*
