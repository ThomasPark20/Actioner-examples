# Technical Analysis Report: Cacti 4HTTP2SHELL Zero-Day RCE (2026-11-30)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-11-30
Version: 1.0 (DRAFT)

## Executive Summary

An unpatched zero-day vulnerability in the Cacti network monitoring platform (version 1.2.31) enables unauthenticated remote code execution when the built-in guest account is enabled. Dubbed "4HTTP2SHELL" (originally "4HTTP2ROOT"), the exploit chain requires only four HTTP requests to progress from an anonymous guest session to arbitrary OS command execution on the Cacti server. The vulnerability was publicly disclosed on November 26, 2026 by researcher "ek0ms savi0r" with a full proof-of-concept, without prior vendor notification. A maintenance-branch patch was merged on November 28, but no official release (1.2.32) has shipped yet. The watchTowr team reported exploitation in the wild as of November 27. The prerequisite -- enabled guest access -- has been disabled by default since Cacti 0.8.7, limiting exposure to deployments where it was explicitly enabled.

## Background: Cacti Network Monitoring Platform

Cacti is a widely deployed open-source network monitoring and graphing framework built on PHP and RRDtool. It is commonly used in enterprise and service-provider environments to monitor network devices via SNMP, storing device credentials (SNMP community strings, SNMPv3 credentials, device login credentials) and maintaining connectivity to routers, switches, and servers across the network. Compromise of a Cacti server therefore provides not only a foothold but also a credential store and network topology map for lateral movement. Cacti instances are frequently exposed to internal management networks and, in some cases, to the internet.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-11-19 | SQL injection component independently reported by Md. Amdadul Bari Imad |
| 2026-11-26 ~20:09 | Researcher "ek0ms savi0r" publishes full PoC, write-up, and video to GitHub ("Sad Girls 0day Club") |
| 2026-11-27 | BleepingComputer and The Hacker News publish coverage; no confirmed exploitation at time of publication |
| 2026-11-27 | watchTowr reports active exploitation via Attacker Eye; Previdian observes 22 time-based SQLi probes from a single source IP against honeypots |
| 2026-11-28 | Cacti developer Sean Mancini confirms patches merged: PR #9013 (1.2.31 branch), PR #9014 (1.2.x branch), PR #9015 (develop/1.3.0 branch) |
| 2026-11-30 | No official Cacti 1.2.32 release yet; patch available only via maintenance-branch commits |

## Root Cause: Stored Second-Order SQL Injection via Unvalidated Guest Profile Setting

The vulnerability is a stored, second-order SQL injection enabled by the failure to validate the `preview_graphs_per_page` user preference as an integer. A guest user stores a malicious string via a prepared statement (which does not enforce type); the value is later concatenated into a SQL `LIMIT` clause without validation, enabling stacked SQL statements that modify the poller configuration table. The modified poller command is then executed by PHP's `popen()` function.

Four distinct failures combine to create the chain:
1. The guest profile write accepts arbitrary strings for a numeric setting
2. Values read from the database skip the validation applied to request input
3. The PDO driver accepts stacked statements in the `LIMIT` clause
4. The poller executes a database-stored command string with no allowlist or sanitization

## Technical Analysis of the Malicious Payload

### 1. Session Acquisition (Request 1)

An anonymous HTTP request to `auth_profile.php?tab=general` on the Cacti instance issues a guest session cookie and a CSRF magic token (`csrfMagicToken`). No credentials are required; the guest account provides implicit access.

**Endpoint:** `GET /cacti/auth_profile.php?tab=general`

### 2. Malicious Preference Write (Request 2)

A POST request to `auth_profile.php?action=update_data` stores a crafted non-integer string in the `preview_graphs_per_page` setting within the `settings_user` database table. The write path uses a prepared statement (so this step is not itself directly injectable), but Cacti never validates that the value is numeric. The crafted string contains a stacked SQL `UPDATE` statement designed to overwrite the `arg1` field in the `poller_item` table.

**Endpoint:** `POST /cacti/auth_profile.php?action=update_data`
**Key parameter:** `preview_graphs_per_page` (expected: integer; injected: SQL payload with stacked `UPDATE`)

### 3. SQL Injection Trigger (Request 3)

A request to `graph_view.php?action=preview` reads the stored `preview_graphs_per_page` value from `settings_user` and concatenates it into the `LIMIT` clause of a query built in `get_allowed_graphs()` (in `lib/auth.php`). Because the value bypasses the request-side integer filter (it was read from the database, not from user input), the stacked SQL statement executes, modifying the `poller_item` table's `arg1` field for a chosen `local_data_id` to contain an attacker-supplied OS command.

**Endpoint:** `GET /cacti/graph_view.php?action=preview`
**Vulnerable code path:** `graph_view.php` -> `get_allowed_graphs()` in `lib/auth.php` -> `LIMIT` clause concatenation

### 4. Command Execution (Request 4)

A request to `graph_realtime.php?action=init` triggers real-time polling. The execution path passes through `poller_realtime.php` and `cmd_realtime.php`, which read the `arg1` field from `poller_item` and pass it to `exec_poll()` in `lib/poller.php`. This function calls PHP's `popen()` with no command allowlist or sanitization, executing the attacker-controlled value as an OS command.

**Endpoint:** `GET /cacti/graph_realtime.php?action=init`
**Vulnerable code path:** `graph_realtime.php` -> `poller_realtime.php` -> `cmd_realtime.php` -> `exec_poll()` in `lib/poller.php` -> `popen()`

### 3. C2 Infrastructure

No specific C2 infrastructure has been associated with this vulnerability. Post-exploitation activity may include writing a PHP web shell to the Cacti web root for persistent access, or establishing reverse shells to attacker-controlled hosts.

### 4. Platform-Specific Behavior

#### Linux (Primary Target)

Cacti is predominantly deployed on Linux. Commands execute as the web server user (typically `www-data`, `apache`, or `nginx`). The PoC demonstrated root-level execution only where the lab instance ran Cacti as root. Post-exploitation may include:
- Writing PHP files to the web root
- Reverse shell via standard Unix utilities (`bash`, `nc`, `curl`, `python`)
- Reading `/include/config.php` for database credentials
- Extracting SNMP community strings and device credentials from the database

### 5. Anti-Forensics / Evasion Techniques

The exploit chain is notable for its evasion characteristics:
- **Legitimate endpoints:** All four requests target normal Cacti application endpoints, blending with legitimate traffic
- **No authentication anomaly:** Guest access is a designed feature, so the session does not trigger authentication failure logs
- **Stored injection:** The SQL payload is stored via a prepared statement and triggered later, defeating request-level WAF signatures
- **Second-order execution:** The command injection is not directly visible in the HTTP request that triggers execution (`graph_realtime.php`); the payload was written to the database in a prior step

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)

### Package / Software Level

| Package / Component | Affected Version | Description |
|---------------------|------------------|-------------|
| Cacti Core | 1.2.31 (confirmed); earlier versions unverified | Stored second-order SQLi to RCE via guest account |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Linux | `include/config.php` | N/A | Contains database credentials; target for post-exploitation credential theft |
| Linux | Web root (e.g., `/var/www/html/cacti/`) | N/A | Check for unexpected PHP files (web shells or marker files) |
| Linux | `/tmp/`, `/var/tmp/` | N/A | Check for recently modified files owned by web server user |

### Network

No specific malicious IPs, domains, or URLs have been published as IOCs for this vulnerability. Detection focuses on the HTTP request patterns against Cacti endpoints.

| Type | Value | Context |
|------|-------|---------|
| URL Pattern | `/cacti/auth_profile.php?action=update_data` | Exploit Step 2: malicious preference write |
| URL Pattern | `/cacti/graph_view.php?action=preview` | Exploit Step 3: SQL injection trigger |
| URL Pattern | `/cacti/graph_realtime.php?action=init` | Exploit Step 4: command execution trigger |

### Behavioral

- **Web server logs:** A single client IP issuing the sequence `auth_profile.php` (GET/POST) -> `graph_view.php?action=preview` -> `graph_realtime.php?action=init` within a short time window (< 10 minutes)
- **Database:** Non-numeric values in `settings_user` table for `preview_graphs_per_page`, `treeview_graphs_per_page`, `realtime_interval`, `min_tree_width`, `max_tree_width`, or `page_refresh`
- **Database:** Unexpected command strings in `poller_item.arg1` that do not match standard data input methods
- **Application logs:** Warnings about non-numeric values in graph display settings in `cacti.log`
- **Process tree:** Unexpected child processes of the web server or poller service account (shells, curl, wget, nc, python)
- **File system:** Newly created PHP files in the Cacti web root directory

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Exploitation of Cacti web application via 4-request chain against guest-accessible endpoints |
| T1078.001 | Valid Accounts: Default Accounts | Abuse of built-in Cacti guest account for unauthenticated access |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | OS command execution via `popen()` after poller table modification |
| T1505.003 | Server Software Component: Web Shell | Possible PHP web shell dropped to web root for persistent access |
| T1565.001 | Data Manipulation: Stored Data Manipulation | Modification of `settings_user` and `poller_item` database tables |
| T1552.001 | Unsecured Credentials: Credentials In Files | Post-exploitation access to `include/config.php` database credentials and stored SNMP/device credentials |

## Impact Assessment

**Breadth:** Limited by the prerequisite that the guest account must be enabled (disabled by default since Cacti 0.8.7). Shodan and Censys data suggest thousands of internet-facing Cacti instances, though the percentage with guest access enabled is unknown. Internal deployments on management networks are also at risk from internal attackers or compromised adjacent hosts.

**Depth:** Critical. Successful exploitation yields arbitrary command execution on the monitoring server, access to stored credentials for all monitored devices (SNMP communities, SNMPv3 credentials, device logins), and the ability to suppress monitoring alerts by modifying poller configurations.

**Stealth:** High. The exploit uses only legitimate application endpoints, generates no authentication failures, and the SQL injection is stored (second-order), making it invisible to request-level inspection. The command injection occurs in a database-stored value, not in the triggering HTTP request.

## Detection & Remediation

### Immediate Detection

**Check if guest access is enabled:**
```sql
-- Run against the Cacti database
SELECT value FROM settings WHERE name = 'guest_user';
-- Non-empty / non-zero = guest access enabled
```

**Check for exploitation artifacts in the database:**
```sql
-- Non-numeric values in numeric user settings (should return 0 rows)
SELECT * FROM settings_user
WHERE name IN ('preview_graphs_per_page', 'treeview_graphs_per_page',
               'realtime_interval', 'min_tree_width', 'max_tree_width', 'page_refresh')
AND value REGEXP '[^0-9]';

-- Unexpected commands in poller items
SELECT local_data_id, arg1 FROM poller_item
WHERE arg1 REGEXP '[;|&`$]|/bin/|/usr/bin/|/tmp/';
```

**Check web server access logs:**
```bash
# Look for the exploit request sequence from a single IP
grep -E 'auth_profile\.php.*action=update_data|graph_realtime\.php.*action=init' /var/log/apache2/access.log
```

### Remediation

1. **Disable guest access immediately:** Console -> Configuration -> Settings -> Authentication -> Guest User -> set to "No User." Confirm that `graph_view.php` redirects unauthenticated users to login.
2. **Restrict network access:** Place the Cacti web interface behind a VPN, reverse-proxy authentication, or IP allowlist. Limit access to trusted management networks.
3. **Apply the maintenance-branch patch:** Merge commit `8910e2aa42bf30d313bdce91c562cb377f3442eb` from PR #9013 (for 1.2.31) or the equivalent for your branch. Test in a lab environment first.
4. **Restrict profile update permissions:** Limit accounts with Update Profile (realm 20) access until patched.
5. **If compromise is suspected:** Isolate the host, preserve for forensics, rotate ALL stored credentials (SNMP communities, SNMPv3 credentials, device logins, database passwords), and rebuild from a clean image.

**Advisory note:** Disabling guest access blocks the unauthenticated path but may not fully address the underlying SQL injection, which the Cacti maintainers note also affects authenticated users with default "Normal User" permissions. The efficacy of disabling guest access as a complete mitigation is configuration-dependent.

### Long-Term Hardening

- Run Cacti web server and poller as a non-privileged, dedicated service account (never root)
- Segment the monitoring server network -- restrict outbound connections to only the devices and protocols polling requires
- Replace SNMPv1/v2c with SNMPv3 (authentication + encryption) where supported
- Use read-only, per-device-class credentials rotated on a schedule
- Implement web application firewall rules to validate that graph display settings are numeric
- Monitor for re-enablement of guest access after configuration restores or imports
- Upgrade to Cacti 1.2.32 when released

## Detection Rules

These detections target the distinctive HTTP request patterns of the Cacti 4HTTP2SHELL exploit chain, focusing on the PoC-specific endpoints (`auth_profile.php?action=update_data`, `graph_realtime.php?action=init`) and post-exploitation process spawning. PoC/advisory-specific altitude; compiles does not equal fires -- verify rules against your web server log format and process telemetry pipeline.

### Sigma: Cacti 4HTTP2SHELL Exploit Chain Web Requests

Detects web server log entries matching the exploit's distinctive endpoint and action parameter combinations -- the guest profile update or realtime graph initialization requests.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check 0 (attacktag excluded, MITRE data URL blocked by proxy). splunk convert 0, log_scale convert 0 (both --without-pipeline). No schema-mapping pipeline for generic webserver logsource. cs-uri-query field may need mapping to your web log field name (e.g., cs-uri-stem+cs-uri-query, request, url). FP risk: legitimate admin profile updates and realtime graph use will match individual selections; correlate with source IP and session identity to reduce noise. -->
```yaml
title: Cacti 4HTTP2SHELL Exploit Chain - Guest Profile Update and Realtime Graph Access
id: f7a3c1d2-8b4e-4f6a-9c10-2d3e4f5a6b7c
status: experimental
description: >
    Detects web server access log entries consistent with the Cacti 4HTTP2SHELL
    exploit chain. The chain uses a guest session to write a malicious value via
    auth_profile.php, trigger SQL injection via graph_view.php, and execute
    commands via graph_realtime.php. This rule fires on the distinctive
    auth_profile.php update_data request or graph_realtime.php init request
    patterns seen in the PoC.
references:
    - https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell
    - https://www.bleepingcomputer.com/news/security/unpatched-cacti-zero-day-with-public-poc-gives-remote-code-execution/
author: Actioner
date: 2026/11/30
tags:
    - attack.t1190
    - attack.t1059.004
logsource:
    category: webserver
detection:
    selection_profile_write:
        cs-uri-query|contains|all:
            - 'auth_profile.php'
            - 'action=update_data'
    selection_realtime_exec:
        cs-uri-query|contains|all:
            - 'graph_realtime.php'
            - 'action=init'
    condition: 1 of selection_*
falsepositives:
    - Legitimate Cacti administrators updating their profile settings
    - Authorized use of real-time graphing features
level: medium
```

### Sigma: Cacti 4HTTP2SHELL Post-Exploitation - Web Server Child Process

Detects suspicious child processes spawned by common web server accounts after successful exploitation -- the `popen()` sink in `lib/poller.php` produces shell children under the web server user. Scope to Cacti hosts to reduce false positives.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check 0 (attacktag excluded). splunk convert 0, log_scale convert 0 (both --without-pipeline). ParentUser is not a standard Sysmon field (Linux process_creation varies by source -- auditd uses auid/uid, osquery uses parent). Adjust ParentUser to your EDR/process telemetry field. FP: Cacti legitimately spawns scripts for data collection; tune with known data-input-method paths. -->
```yaml
title: Cacti 4HTTP2SHELL Post-Exploitation - Suspicious Child Process from Web Server
id: b8d4e2f3-9c5a-4d7b-ae21-3e4f5a6b7c8d
status: experimental
description: >
    Detects suspicious child processes spawned by common web server accounts
    (www-data, apache, nginx) that may indicate successful exploitation of the
    Cacti 4HTTP2SHELL chain. After the popen() call in lib/poller.php executes
    the attacker-controlled command, shell processes or common post-exploitation
    tools appear as children of the web server process.
references:
    - https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell
    - https://www.bleepingcomputer.com/news/security/unpatched-cacti-zero-day-with-public-poc-gives-remote-code-execution/
author: Actioner
date: 2026/11/30
tags:
    - attack.t1059.004
    - attack.t1190
logsource:
    category: process_creation
    product: linux
detection:
    selection_parent:
        ParentUser:
            - 'www-data'
            - 'apache'
            - 'nginx'
            - 'cacti'
    selection_child:
        Image|endswith:
            - '/sh'
            - '/bash'
            - '/dash'
            - '/curl'
            - '/wget'
            - '/python'
            - '/python3'
            - '/perl'
            - '/nc'
            - '/ncat'
            - '/php'
    condition: selection_parent and selection_child
falsepositives:
    - Legitimate Cacti data collection scripts that spawn shell processes
    - Custom Cacti plugins or data input methods
level: medium
```

### Snort: Cacti 4HTTP2SHELL Guest Profile Write and Realtime Exec

Two rules detecting the exploit's most distinctive HTTP requests: the POST to `auth_profile.php?action=update_data` with the `preview_graphs_per_page` parameter (Step 2), and the GET to `graph_realtime.php?action=init` (Step 4).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -c snort-test.conf -T exit 0. Snort 2.9.20 (not v3); uses http_uri and http_client_body sticky buffers. SID 2100101 keys on the profile-write POST with the preference parameter in the body, which is the most distinctive step (normal profile edits rarely include preview_graphs_per_page). SID 2100102 keys on graph_realtime.php?action=init, which is broader (legitimate realtime graph use). Deploy both; correlate alerts from the same source IP. -->
```snort
alert tcp $HOME_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Cacti 4HTTP2SHELL Guest Profile Write (auth_profile update_data)"; flow:established,to_server; content:"auth_profile.php"; http_uri; content:"action=update_data"; http_uri; content:"preview_graphs_per_page"; http_client_body; classtype:web-application-attack; reference:url,github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell; sid:2100101; rev:1;)

alert tcp $HOME_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Cacti 4HTTP2SHELL Realtime Graph Command Exec (graph_realtime init)"; flow:established,to_server; content:"graph_realtime.php"; http_uri; content:"action=init"; http_uri; classtype:web-application-attack; reference:url,github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell; sid:2100102; rev:1;)
```

### Suricata: Cacti 4HTTP2SHELL Guest Profile Write and Realtime Exec

Two rules using Suricata's dot-notation HTTP buffers to detect the same exploit-chain requests: the POST with `preview_graphs_per_page` in the body (Step 2) and the realtime graph initialization (Step 4).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T -S exit 0 (Suricata 7.0.3). Uses http.method, http.uri, http.request_body dot-notation buffers. SID 2200101 anchors on POST method + auth_profile.php URI + preview_graphs_per_page in body (highest fidelity). SID 2200102 anchors on graph_realtime.php + action=init (broader). Same correlation guidance as Snort pair. -->
```suricata
alert http $HOME_NET any -> $HOME_NET any (msg:"Actioner - Cacti 4HTTP2SHELL Guest Profile Write (auth_profile update_data)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"auth_profile.php"; content:"action=update_data"; http.request_body; content:"preview_graphs_per_page"; fast_pattern; classtype:web-application-attack; reference:url,github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell; metadata:author Actioner, created_at 2026-11-30; sid:2200101; rev:1;)

alert http $HOME_NET any -> $HOME_NET any (msg:"Actioner - Cacti 4HTTP2SHELL Realtime Graph Command Exec (graph_realtime init)"; flow:established,to_server; http.uri; content:"graph_realtime.php"; fast_pattern; content:"action=init"; classtype:web-application-attack; reference:url,github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell; metadata:author Actioner, created_at 2026-11-30; sid:2200102; rev:1;)
```

### YARA: N/A

No file-level indicators (malware samples, distinctive string patterns, byte sequences) have been published for this vulnerability. The exploit chain is entirely HTTP-based with database-stored payloads. YARA detection is not applicable.

## Lessons Learned

1. **Second-order injection defeats request-level inspection.** The malicious payload enters the database via a prepared statement and is triggered by a separate, clean request. Web application firewalls that only inspect individual requests miss this pattern. Detection must correlate across multiple requests or audit database state.

2. **Monitoring platforms are high-value targets.** Cacti stores credentials for every device it monitors. Compromise of a monitoring server provides an attacker with a credential vault and network topology map, enabling rapid lateral movement into core infrastructure.

3. **Default-off is not enough.** While guest access has been disabled by default since Cacti 0.8.7, many deployments enable it for convenience. Security-critical features that can be re-enabled by any administrator (or restored from backup) need ongoing monitoring, not just secure defaults.

4. **Database-stored commands are implicit code execution.** Any application that reads commands from the database and passes them to `exec`/`popen`/`system` creates a "write-to-database = code execution" primitive. The poller's `arg1` -> `popen()` path is a design weakness independent of this specific injection vector.

## Sources

- [BleepingComputer - Unpatched Cacti zero-day with public PoC gives remote code execution](https://www.bleepingcomputer.com/news/security/unpatched-cacti-zero-day-with-public-poc-gives-remote-code-execution/) -- primary news coverage, vendor statement from Sean Mancini, patch PR details
- [The Hacker News - Unpatched Cacti Zero-Day Enables RCE](https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html) -- additional technical details, GHSA-5x85-g4vc-gq53 identifier, affected code paths, vendor fix timeline
- [RavenAI - Four Requests to Shell: Ek0ms's Cacti 0-Day Chain](https://ravenai.sh/blog/four-requests-to-shell-cacti) -- independent technical analysis confirming the 4-request chain, code path details
- [watchTowr - 4HTTP2ROOT Cacti Zero-Day FAQ](https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/) -- exploitation-in-the-wild reporting, timeline
- [Cloud Security Alliance - CSA Research Note: Cacti 4HTTP2SHELL](https://labs.cloudsecurityalliance.org/research/csa-research-note-cacti-4http2shell-monitoring-plane-zero-da/) -- comprehensive technical reconstruction, affected files and code paths, remediation guidance
- [Threadlinqs - TL-2026-6953](https://intel.threadlinqs.com/threat/TL-2026-6953) -- MITRE ATT&CK mappings, detection correlation rules (SPL/KQL/Sigma), related CVE triage
- [InfoSecMonkey - Cacti 4HTTP2SHELL: Check, Mitigate, Hunt](https://infosecmonkey.com/cacti-4http2shell-zero-day/) -- defensive summary, database audit queries, detection indicators
- [ek0ms savi0r - Sad Girls 0day Club / 4http2shell](https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell) -- original PoC repository
- [Cacti GitHub PR #9013](https://github.com/cacti/cacti/pull/9013) -- maintenance-branch patch for 1.2.31

---
*Report generated by Actioner*
