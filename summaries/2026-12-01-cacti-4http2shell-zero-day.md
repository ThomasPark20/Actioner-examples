# Cacti 4HTTP2SHELL / 4HTTP2ROOT Zero-Day -- Draft Technical Analysis

**Report Date:** 2026-12-01
**Status:** DRAFT
**TLP:** CLEAR
**Advisory ID:** GHSA-5x85-g4vc-gq53
**CVE:** Not Assigned
**CVSS 3.1:** 8.8 (Vendor, Authenticated) / 9.8 (Previdian, Unauthenticated Chain)

---

## Executive Summary

A critical zero-day vulnerability in Cacti Core <= 1.2.31, an open-source network monitoring platform, enables unauthenticated remote code execution (RCE) in as few as four HTTP requests when the guest account is enabled. The vulnerability chain, publicly dubbed "4HTTP2SHELL" (also "4HTTP2ROOT"), combines a second-order SQL injection in user profile settings with an unsanitized command execution path through the Cacti poller subsystem.

The PoC was publicly released on November 26, 2026 by researcher "ek0ms savi0r." Active exploitation was first observed on November 27, 2026 at approximately 08:48 UTC. As of December 1, 2026, Previdian has observed 1,841 exploitation attempts from 111 unique source IPs across 20 countries. No confirmed successful compromises have been reported from these observations.

A vendor patch has been merged into maintenance branches, with the fix expected in Cacti 1.2.32. No CVE has been assigned. Organizations running internet-facing Cacti instances should apply the patch immediately and disable guest access.

---

## Background

**Cacti** is a widely deployed open-source network fault management and performance monitoring framework built on RRDTool. It provides SNMP-based data collection, graphing, and alerting. Cacti stores network device credentials (SNMP community strings, SSH keys, device logins) in its database, making it a high-value target for attackers seeking lateral movement into managed network infrastructure.

The vulnerability was independently discovered by **Md. Amdadul Bari Imad** (Bangladesh-based DevOps engineer) who reported it privately on November 19, 2026. A separate public PoC was released on November 26, 2026 by researcher **ek0ms savi0r** via the GitHub repository "Sad-Girls-0day-Club." The Cacti team published advisory GHSA-5x85-g4vc-gq53 on November 29, 2026, two days after the first observed exploitation attempts.

**Key conditions:**
- **Unauthenticated chain:** Requires the Cacti guest account to be enabled (disabled by default since Cacti 0.8.7)
- **Authenticated chain:** Any user with default "Normal User" permissions (Realm 7: View Graphs, Realm 20: Update Profile) can exploit the flaw -- no special configuration required

---

## Technical Analysis

### Vulnerability Classification

- **CWE-20:** Improper Input Validation
- **CWE-89:** SQL Injection (Second-Order, Stacked Queries)
- **Type:** Second-order (stored) SQL injection leading to OS command injection
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (unauthenticated chain)

### Exploitation Chain (4 Stages)

The attack exploits four distinct failure boundaries in the Cacti codebase:

#### Stage 1: Session Acquisition & Setting Injection

**Endpoint:** `POST /cacti/auth_profile.php?tab=general&action=update_data`
**Parameters:** `name=preview_graphs_per_page`, `value=<SQL_PAYLOAD>`, `__csrf_magic=<token>`

The attacker establishes a guest session and writes an arbitrary string into the `preview_graphs_per_page` user setting via the `update_data` action in `auth_profile.php`. The API function `api_auth_update_user_setting()` stores the value in the `settings_user` database table using a prepared statement but performs no type validation -- a setting expected to be a positive integer accepts arbitrary SQL syntax.

**Failure Point 1:** Missing integer type enforcement on numeric user settings at write time.

#### Stage 2: Stored Value Bypass of Request Validation

**Endpoint:** `GET /cacti/graph_view.php?action=preview&header=false&reset=1`

When `graph_view.php` loads with `reset=1` (which clears session copies), `validate_store_request_vars()` in `lib/html_utility.php` falls back to the stored database default for the `graphs` request variable. The `FILTER_VALIDATE_INT` check applies only to request-supplied values, not to database-sourced defaults.

**Failure Point 2:** Stored database values bypass the integer validation applied to HTTP request parameters.

#### Stage 3: SQL Injection via LIMIT Clause

**Vulnerable Code Path:** `lib/auth.php` -> `get_allowed_graphs()` (~lines 1517-1566)

The unvalidated value from `preview_graphs_per_page` is concatenated directly into a `$sql_limit` variable and appended to an unprepared `db_fetch_assoc()` query. The PDO connection in `lib/database.php` leaves emulated prepares and multi-statements enabled, allowing stacked SQL statements to execute. The injected stacked statement modifies the `poller_item` table, specifically the `arg1` field, replacing a legitimate poller command with an attacker-controlled shell command.

**Failure Point 3:** PDO multi-statement execution via concatenated LIMIT clause enables stacked query injection.

#### Stage 4: Command Execution via Poller

**Endpoint:** `GET /cacti/graph_realtime.php?action=init&local_graph_id=<ID>&graph_start=<TS>`

The realtime graph endpoint triggers the poller subsystem (`poller_realtime.php` -> `cmd_realtime.php`), which reads the `arg1` field from `poller_item` and passes it to `exec_poll()`, which calls PHP's `popen()` with no command allowlist or sanitization. The attacker's shell command executes as the Cacti server process user.

**Failure Point 4:** The poller executes database-stored command strings via `popen()` without validation.

### Post-Exploitation Impact

- **Full database access:** Read/write to the entire Cacti database as the application DB user
- **Credential exposure:** Cacti stores SNMP community strings, SSH keys, and device login credentials
- **Privilege escalation:** Attackers can grant themselves console/admin realms via SQL injection
- **Lateral movement:** Compromised network device credentials enable pivoting into managed infrastructure
- **Webshell deployment:** The PoC chain stages a PHP webshell in the Cacti web tree

### Observed Exploitation Activity

| Metric | Value |
|--------|-------|
| First observed | 2026-11-27 ~08:48 UTC |
| Last observed | 2026-11-30 |
| Total attempts | 1,841 |
| Unique source IPs | 111 |
| Countries observed | 20 (AU, BG, CH, CN, DE, EG, FR, GB, HK, ID, IT, JP, MA, MY, NL, RO, SG, TR, TW, US) |
| Callback hosts observed | 6 (details enterprise-only) |
| User agents observed | 30 (details enterprise-only) |
| Confirmed compromises | 0 (from sensor observations) |

Initial exploitation attempts used time-based SQL injection payloads for reconnaissance. Later attempts progressed to configuration modification consistent with the full RCE chain.

---

## IOCs

> **Note:** Specific attacker IP addresses, callback host domains, User-Agent strings, and payload hashes are classified as Enterprise-only by Previdian. The below are observable indicators from public sources.

### Network Indicators

| Type | Indicator | Context |
|------|-----------|---------|
| URL Path | `/auth_profile.php?tab=general&action=update_data` | Injection endpoint (Stage 1) |
| URL Path | `/graph_view.php?action=preview&header=false&reset=1` | SQL trigger endpoint (Stage 2) |
| URL Path | `/graph_realtime.php?action=init` | Command execution trigger (Stage 4) |
| POST Parameter | `name=preview_graphs_per_page` with non-numeric `value` | Injection payload |
| PoC Repository | `hxxps://github[.]com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell` | PoC source |

### Host Indicators

| Type | Indicator | Context |
|------|-----------|---------|
| Database Table | `settings_user` -- non-numeric values in `preview_graphs_per_page`, `treeview_graphs_per_page`, `realtime_interval`, `min_tree_width`, `max_tree_width`, `page_refresh` | Injection artifact |
| Database Table | `poller_item` -- unexpected values in `arg1` field | Command injection artifact |
| File System | Unexpected PHP files in Cacti web directories | Webshell deployment |
| Process | Web server user spawning `/bin/sh`, `/bin/bash`, `curl`, `wget`, `nc` | Command execution |
| Log | PHP warnings about non-numeric values in pagination/LIMIT handling | Application-level indicator |

### Patch Commit Hashes (for verification)

| Branch | Commit | PR |
|--------|--------|----|
| 1.2.31 maintenance | `8910e2aa42bf30d313bdce91c562cb377f3442eb` | [#9013](https://github.com/Cacti/cacti/pull/9013) |
| 1.2.x | `49fd19b5eb81c550225a6a3475c6f10384be37dc` | [#9014](https://github.com/Cacti/cacti/pull/9014) |
| develop/1.3.0 | `e23470d817222387f3441139e014ad21135b171e` | [#9015](https://github.com/Cacti/cacti/pull/9015) |

---

## MITRE ATT&CK Mapping

| Technique | ID | Description | Chain Stage |
|-----------|----|-------------|-------------|
| Exploit Public-Facing Application | T1190 | Exploitation of Cacti web interface via SQL injection | Stages 1-3 |
| Command and Scripting Interpreter: Unix Shell | T1059.004 | OS command execution via poller `popen()` | Stage 4 |
| Valid Accounts: Default Accounts | T1078.001 | Abuse of Cacti guest account for initial access | Stage 1 |
| Exploitation for Privilege Escalation | T1068 | SQL injection to grant admin realms | Post-exploitation |
| Server Software Component: Web Shell | T1505.003 | PHP webshell deployment in Cacti web tree | Post-exploitation |
| Unsecured Credentials: Credentials in Files | T1552.001 | Access to SNMP strings, SSH keys, device credentials stored in Cacti DB | Post-exploitation |
| Modify System Process | T1543 | Modification of poller_item entries to execute arbitrary commands | Stage 3-4 |

---

## Detection & Remediation

### Immediate Remediation Steps

1. **Apply the vendor patch:** Download and apply commit `8910e2a` for Cacti 1.2.31 or upgrade to 1.2.32 when released
   ```
   wget https://github.com/Cacti/cacti/commit/8910e2aa42bf30d313bdce91c562cb377f3442eb.patch
   cd /path/to/cacti && patch -p1 < 8910e2aa42bf30d313bdce91c562cb377f3442eb.patch
   ```
2. **Disable guest access:** Console -> Configuration -> Settings -> Authentication -> Guest User -> "No User"
3. **Restrict network exposure:** Place Cacti behind VPN, reverse-proxy authentication, or IP allowlist
4. **Limit Realm 20 (Update Profile):** Remove from untrusted accounts until patched
5. **Audit database for compromise indicators:**
   - Check `settings_user` for non-numeric values in numeric preferences
   - Check `poller_item` for unexpected values in `arg1`, `host_id`, or `action` fields
6. **Hunt for webshells:** Scan Cacti web directories for unexpected or recently modified PHP files
7. **Rotate credentials:** If compromise is suspected, rotate all SNMP community strings, SSH keys, and device credentials stored in Cacti

### Detection Opportunities

- **Web access logs:** POST requests to `auth_profile.php?action=update_data` with `preview_graphs_per_page` parameter, especially from guest sessions, followed by requests to `graph_view.php?action=preview&reset=1` and `graph_realtime.php?action=init`
- **Application logs:** PHP warnings about non-numeric values in pagination or LIMIT handling
- **Database monitoring:** Changes to `settings_user` and `poller_item` tables, especially non-numeric values in numeric fields
- **Process monitoring:** Web server or PHP-FPM processes spawning shell interpreters or network utilities
- **File integrity monitoring:** New or modified PHP files in the Cacti web tree

---

## Detection Rules

### Sigma Rule 1: Cacti 4HTTP2SHELL Web Exploitation Chain - Profile Update Endpoint

Detects POST requests to the `auth_profile.php?action=update_data` injection endpoint.
<!-- audit: Targets the first stage of the exploitation chain. The endpoint is legitimate but POST to update_data with specific parameters is the most distinctive network indicator available. No payload content inspection -- SQL payload varies. -->

| Attribute | Value |
|-----------|-------|
| File | `/tmp/actioner/cacti-4http2shell-web-exploitation-chain.yml` |
| Compile Status | PASS (sigma convert to Splunk exit 0, LogScale exit 0; sigma check failed only due to network issue fetching MITRE ATT&CK data externally, not rule syntax) |
| Confidence | **Medium** |
| Splunk Query | `"cs-uri-query"="*action=update_data*" "cs-uri-stem"="*/auth_profile.php" "cs-method"="POST"` |
| LogScale Query | `"cs-uri-query"=/action=update_data/i "cs-uri-stem"=/\/auth_profile\.php$/i "cs-method"=/^POST$/i` |

### Sigma Rule 2: Cacti 4HTTP2SHELL - Realtime Graph Endpoint Access

Detects access to `graph_realtime.php?action=init`, the command execution trigger endpoint.
<!-- audit: Low confidence because this endpoint has legitimate use by administrators. Useful as a correlated indicator alongside Rule 1 detections. -->

| Attribute | Value |
|-----------|-------|
| File | `/tmp/actioner/cacti-4http2shell-graph-realtime-access.yml` |
| Compile Status | PASS (sigma convert to Splunk exit 0, LogScale exit 0) |
| Confidence | **Low** |
| Splunk Query | `"cs-uri-stem"="*/graph_realtime.php" "cs-uri-query"="*action=init*"` |
| LogScale Query | `"cs-uri-stem"=/\/graph_realtime\.php$/i "cs-uri-query"=/action=init/i` |

### Sigma Rule 3: Cacti 4HTTP2SHELL - Suspicious Process Spawned by Web Server

Detects web server or PHP processes spawning shell interpreters or network utilities consistent with popen() command execution.
<!-- audit: Behavioral rule. Will produce false positives from legitimate CGI scripts and normal Cacti poller operations. Requires tuning per environment. Not specific to 4HTTP2SHELL -- covers general web-to-shell execution. -->

| Attribute | Value |
|-----------|-------|
| File | `/tmp/actioner/cacti-4http2shell-process-execution.yml` |
| Compile Status | PASS (sigma convert to Splunk exit 0, LogScale exit 0) |
| Confidence | **Low** (behavioral) |
| Splunk Query | `ParentImage IN ("*/apache2", "*/httpd", "*/nginx", "*/php-fpm", "*/php-cgi", "*/php") Image IN ("*/sh", "*/bash", "*/dash", "*/curl", "*/wget", "*/python", "*/python3", "*/perl", "*/nc", "*/ncat", "*/socat", "*/id", "*/whoami", "*/uname")` |
| LogScale Query | `ParentImage=/\/apache2$/i or ParentImage=/\/httpd$/i or ... Image=/\/sh$/i or Image=/\/bash$/i or ...` (full query in rule file) |

### Suricata Rules: Cacti 4HTTP2SHELL Exploitation Chain

Three rules covering each observable stage of the exploitation chain.
<!-- audit: HTTP content matching on URI paths and parameters. SID 2026001 (profile update + preview_graphs_per_page body content) is the highest-signal rule. SID 2026002 and 2026003 are low-confidence endpoint-only matches that benefit from correlation. -->

| Attribute | Value |
|-----------|-------|
| File | `/tmp/actioner/cacti-4http2shell-suricata.rules` |
| Rules | SID 2026001 (Profile Update SQLi), SID 2026002 (Graph Realtime Init), SID 2026003 (Graph Preview Reset) |
| Compile Status | **PASS** (suricata -T exit 0, "Configuration provided was successfully loaded") |
| Confidence | **Medium** (SID 2026001), **Low** (SID 2026002, 2026003) |

### Snort Rules: Cacti 4HTTP2SHELL Exploitation Chain

Three rules mirroring the Suricata coverage for Snort deployments.
<!-- audit: Equivalent logic to Suricata rules. Validated with snort -T (exit 0). The pidfile suffix error in initial validation was a snort CLI artifact with long filenames, not a rule syntax issue -- resolved by using short filename. -->

| Attribute | Value |
|-----------|-------|
| File | `/tmp/actioner/cacti-4http2shell-snort.rules` |
| Rules | SID 4002001 (Profile Update SQLi), SID 4002002 (Graph Realtime Init), SID 4002003 (Graph Preview Reset) |
| Compile Status | **PASS** (snort -T exit 0 with short filename copy) |
| Confidence | **Medium** (SID 4002001), **Low** (SID 4002002, 4002003) |

### YARA Rules: Cacti 4HTTP2SHELL Post-Exploitation Artifacts

Two rules targeting webshell deployment and poller file tampering.
<!-- audit: Generic PHP webshell detection scoped by obfuscation indicators. The poller modification rule is Cacti-specific but low confidence due to legitimate poller files potentially matching. Scan against Cacti web directories only. -->

| Attribute | Value |
|-----------|-------|
| File | `/tmp/actioner/cacti-4http2shell-webshell.yar` |
| Rules | `cacti_4http2shell_webshell_indicator`, `cacti_4http2shell_poller_modification` |
| Compile Status | **PASS** (yarac exit 0) |
| Confidence | **Medium** (webshell), **Low** (poller modification) |

---

## Sources

1. [The Hacker News - Unpatched Cacti Zero-Day Enables RCE in Just 4 HTTP Requests](https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html) -- Primary reporting with exploitation chain details and vendor statement
2. [SecurityWeek - 4HTTP2SHELL Cacti Vulnerability Exploited in Attacks](https://www.securityweek.com/4http2shell-cacti-vulnerability-exploited-in-attacks/) -- Active exploitation confirmation and CVSS scoring
3. [Cacti GitHub Advisory GHSA-5x85-g4vc-gq53](https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53) -- Vendor advisory with vulnerable code paths, CWEs, and patch details
4. [watchTowr - 4HTTP2ROOT Cacti Zero-Day FAQ](https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/) -- Independent analysis and exploitation confirmation
5. [Previdian - Cacti Zero-Day: What We Know So Far](https://blog.previdian.com/cacti-zero-day-what-we-know-so-far/) -- Honeypot observations, exploitation statistics, and timeline
6. [Previdian VULN-2026-0010 Tracker](https://previdian.com/VULN-2026-0010) -- Exploitation telemetry, CVSS 9.8 scoring, sensor statistics
7. [RavenAI - Four Requests to Shell: Cacti](https://ravenai.sh/blog/four-requests-to-shell-cacti) -- Independent technical analysis of the exploitation chain
8. [PoC Repository - ekomsSavior/Sad-Girls-0day-Club](https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell) -- Original PoC disclosure (WARNING: may contain malicious code)
9. [Cacti Patch PR #9013 (1.2.31)](https://github.com/Cacti/cacti/pull/9013) -- Vendor fix for 1.2.31 maintenance branch
10. [Cacti Patch Commit 8910e2a](https://github.com/Cacti/cacti/commit/8910e2aa42bf30d313bdce91c562cb377f3442eb) -- Detailed patch diff

---

*This report was generated in DRAFT mode by an automated CTI analysis pipeline. All detection rules have been syntax-validated against their respective compilers. IOCs from Previdian's enterprise-only feed (attacker IPs, callback domains, User-Agent strings, payload hashes) should be incorporated when available. This report should be reviewed by a human analyst before distribution.*
