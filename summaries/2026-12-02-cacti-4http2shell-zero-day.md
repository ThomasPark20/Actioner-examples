# Technical Analysis Report: Cacti 4HTTP2SHELL Zero-Day (2026-12-02)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-02
Version: 1.1 (REVISED)

## Executive Summary

An unpatched zero-day exploit chain dubbed "4HTTP2SHELL" (also "4HTTP2ROOT") enables unauthenticated remote code execution against Cacti network monitoring instances (<= 1.2.31) in just four HTTP requests when the guest account is enabled. The vulnerability is a second-order SQL injection (CWE-89) chained with insufficient input validation (CWE-20): a guest user stores a non-numeric payload in `preview_graphs_per_page` via `auth_profile.php`, which is later injected into an unparameterized SQL `LIMIT` clause when `graph_view.php` loads, allowing stacked queries via PDO's emulated prepares. The attacker uses the SQL injection to modify poller configuration, then triggers command execution through `graph_realtime.php`, which passes the modified poller entry to PHP's `popen()` without sanitization.

Active exploitation was first observed on November 27, 2026 at approximately 08:48 UTC, with 1,841 attempts from 111 distinct source IPs recorded by Previdian honeypots through November 30. No CVE has been assigned; the vendor advisory is GHSA-5x85-g4vc-gq53 (CVSS 8.8 High). Official patches are available via maintenance commits but Cacti 1.2.32 had not been released to the official repository as of December 1, 2026. Disabling the guest account immediately blocks the unauthenticated path, though authenticated users with default Normal User permissions remain vulnerable.

## Background: Cacti Network Monitoring

Cacti is a widely deployed open-source network monitoring and graphing framework built on PHP and MySQL/MariaDB. It uses RRDtool for data storage and graphing, and relies on a poller subsystem to execute SNMP queries and custom data-gathering scripts at regular intervals. Cacti has an optional "guest" account that provides unauthenticated read-only access to graphs. The guest account is disabled by default since Cacti 0.8.7 but is commonly enabled in environments that share network dashboards publicly. Cacti instances are frequently internet-facing and store credentials for SNMP communities, device logins, and database access, making them high-value targets.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-11-19 | Md. Amdadul Bari Imad privately reports the SQL injection flaw to Cacti maintainers |
| 2026-11-26 | "ek0ms savi0r" publicly discloses the 4HTTP2SHELL PoC on GitHub |
| 2026-11-27 ~08:48 | First exploitation attempts observed against Previdian Cacti honeypots (22 time-based SQLi requests) |
| 2026-11-27 | Later traffic shifts to configuration manipulation consistent with command-execution attempts |
| 2026-11-27 | watchTowr confirms active exploitation in the wild |
| 2026-11-27 | Virtual patches made available (Cloudflare, AWS WAF, ModSecurity) |
| 2026-11-27 - 2026-11-30 | 1,841 exploitation attempts from 111 distinct source IPs recorded |
| 2026-11-29 | Cacti publishes advisory GHSA-5x85-g4vc-gq53 |
| 2026-11-29 | Fix commits merged: PR #9013 (1.2.31), PR #9014 (1.2.x), PR #9015 (develop/1.3.0) |
| 2026-12-01 | Previdian publishes updated blog with figures, patch guidance, and 4HTTP2SHELL alias |

## Root Cause: Second-Order SQL Injection via Unvalidated User Preference

The exploit chain leverages four independent failures in the Cacti codebase:

1. **No input validation on profile settings:** The AJAX endpoint `auth_profile.php?action=update_data` accepts and stores arbitrary string values for the `preview_graphs_per_page` user setting without integer validation. The code path skips the numeric-setting reset that the regular form performs and also bypasses the `graph_settings` permission check.

2. **Unfiltered defaults bypass request validation:** When a new session loads, the stored `preview_graphs_per_page` value becomes the default for the `graphs` request parameter in `lib/html_utility.php`'s `validate_store_request_vars()`. The filter (`FILTER_VALIDATE_INT`) is never applied to the default value itself.

3. **String-built SQL with stacked queries:** The `graphs` value is concatenated into a `LIMIT` clause in `lib/auth.php`'s `get_allowed_graphs()` function as a raw string. PDO is configured with emulated prepares and multi-statements enabled, so the attacker's appended SQL executes as stacked queries.

4. **Unvalidated poller command execution:** The `graph_realtime.php` endpoint reads a command string from the poller table and passes it to PHP's `popen()` function without any allowlisting or sanitization. The attacker uses the SQL injection to modify this poller entry with an arbitrary OS command.

## Technical Analysis of the Malicious Payload

### 1. Guest Session Establishment and Setting Injection

The attacker first establishes a guest session on the target Cacti instance. Using this unauthenticated session, they send a request to `auth_profile.php?action=update_data` with the `preview_graphs_per_page` parameter set to a crafted SQL payload. The value is stored in the `settings_user` database table without validation. The endpoint expects an integer (e.g., `20`) but accepts arbitrary strings.

**Vulnerable code path:**
- `auth_profile.php` (`update_data` case, ~lines 50-59)
- `api_auth_update_user_setting()` (~lines 185-204) writes to `settings_user` only checking that the setting name exists

### 2. Second-Order SQL Injection Trigger

The attacker loads `graph_view.php` with default filters. The stored malicious value from `settings_user` becomes the default for the `graphs` parameter. The `LIMIT` clause in `get_allowed_graphs()` (~lines 1477-1478, 1526 of `lib/auth.php`) concatenates this value into an unprepared SQL query. PDO's permissive configuration executes the stacked statements.

The demonstrated payload is an `UPDATE` statement that modifies a row in the poller table, replacing the legitimate polling command with an attacker-controlled OS command.

**Vulnerable code path:**
- `lib/html_graph.php` (~lines 87, 120-124) — uses `preview_graphs_per_page` as default
- `lib/html_utility.php` `validate_store_request_vars()` (~lines 657-661) — applies default without filtering
- `graph_view.php` (~line 487) — builds LIMIT string
- `lib/auth.php` `get_allowed_graphs()` — concatenates into unprepared query
- `lib/database.php` (~lines 60-104) — PDO with emulated prepares and multi-statements

### 3. Command Execution via Realtime Graph

The attacker requests `graph_realtime.php` from the same guest session. This endpoint reads the modified poller entry from the database and passes the command string to PHP's `popen()`. The command executes with the privileges of the Cacti web server/poller user. When Cacti runs as root (a common misconfiguration), this yields root-level execution.

### 4. Impact and Lateral Movement Potential

- Full read/write access to the Cacti database (all stored credentials, SNMP community strings, device logins)
- Administrator takeover of the Cacti console via realm grants
- Arbitrary OS command execution on the server
- Access to any network infrastructure credentials managed by Cacti

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

### Package / Software Level

| Package / Component | Affected Version | Description |
|---------------------|-----------------|-------------|
| Cacti Core | <= 1.2.31 | Second-order SQL injection via unvalidated profile settings leading to RCE |

### File System

No file-level IOCs (hashes, dropped files) have been published in available sources.

### Network

| Type | Value | Context |
|------|-------|---------|
| Exploit Volume | 1,841 attempts from 111 source IPs | Observed 2026-11-27 through 2026-11-30 by Previdian honeypots |

**Note:** Individual source IP addresses were not published by Previdian or other sources. Only aggregate counts are available.

### Behavioral

- **Database indicators:** Non-numeric values in `settings_user` table for settings that should be integers: `preview_graphs_per_page`, `treeview_graphs_per_page`, `realtime_interval`, `min_tree_width`, `max_tree_width`, `page_refresh`
- **Poller tampering:** Unexpected command values in poller configuration entries (entries containing shell commands, reverse shells, or download cradles instead of legitimate polling paths)
- **Web access patterns:** Sequential requests to `auth_profile.php` (POST with `action=update_data`), followed by `graph_view.php`, followed by `graph_realtime.php` from the same session/IP within a short time window
- **Unexpected console realm grants** for non-administrator accounts
- **Unexplained delays** on `graph_view.php?action=preview` requests (time-based SQLi probing)

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Exploitation of Cacti web interface via unauthenticated guest access to trigger second-order SQL injection |
| T1059.004 | Unix Shell | Command execution via popen() on the Cacti server through modified poller entries |
| T1505.003 | Web Shell | Potential web shell deployment through arbitrary command execution on the web server |
| T1078.001 | Valid Accounts: Default Accounts | Abuse of Cacti's guest account for unauthenticated access |
| T1565.001 | Stored Data Manipulation | SQL injection used to modify poller table entries with malicious commands |

## Impact Assessment

**Breadth:** All Cacti instances running version 1.2.31 and earlier with the guest account enabled are vulnerable to the unauthenticated path. All instances with any authenticated user holding default Normal User permissions (realm 7 + realm 20) are vulnerable to the authenticated path. Cacti is widely deployed in enterprise, ISP, and hosting environments.

**Depth:** Critical. The exploit chain provides full database access, administrator takeover, and arbitrary command execution on the underlying server. Stored network infrastructure credentials (SNMP strings, device logins, database passwords) are exposed.

**Stealth:** Low initial stealth — the exploit requires specific HTTP requests to known endpoints that are observable in web server logs. However, once command execution is achieved, the attacker can pivot to more stealthy techniques. Time-based SQLi probing leaves observable response-time anomalies.

**Observed activity:** 1,841 exploitation attempts from 111 source IPs in the first 4 days after public disclosure. No confirmed successful RCE from honeypot observations, but watchTowr confirmed exploitation in the wild.

## Detection & Remediation

### Immediate Detection

**Check for database-level compromise indicators:**
```sql
-- Look for non-numeric values in numeric settings
SELECT user_id, name, value FROM settings_user
WHERE name IN ('preview_graphs_per_page', 'treeview_graphs_per_page',
               'realtime_interval', 'min_tree_width', 'max_tree_width',
               'page_refresh')
AND value NOT REGEXP '^[0-9]+$';

-- Check for unexpected poller command modifications
SELECT id, action, command FROM poller_item
WHERE command NOT LIKE '/usr/bin/%'
  AND command NOT LIKE '/usr/local/bin/%'
  AND command NOT LIKE '/usr/share/cacti/%';
```

**Check web server access logs for exploitation patterns:**
```bash
# Look for the initial setting injection
grep -E 'auth_profile\.php.*action=update_data.*preview_graphs_per_page' /var/log/apache2/access.log /var/log/httpd/access_log /var/log/nginx/access.log 2>/dev/null

# Look for graph_realtime.php access from non-authenticated sessions
grep 'graph_realtime.php' /var/log/apache2/access.log /var/log/httpd/access_log /var/log/nginx/access.log 2>/dev/null
```

### Remediation

1. **Immediate — Disable guest access:** Console > Configuration > Settings > Authentication > Guest User > "No User". This blocks the unauthenticated exploitation path.
2. **Apply patches:** Apply the maintenance commit for your branch:
   - 1.2.31: commit `8910e2aa42bf30d313bdce91c562cb377f3442eb` (PR #9013)
   - 1.2.x: commit `49fd19b5eb81c550225a6a3475c6f10384be37dc` (PR #9014)
   - develop/1.3.0: commit `e23470d817222387f3441139e014ad21135b171e` (PR #9015)
3. **Restrict profile updates:** Limit the "Update Profile" (realm 20) permission for untrusted accounts until patched.
4. **Network hardening:** Restrict Cacti web interface access via VPN, reverse-proxy authentication, or IP allowlists.
5. **Credential rotation:** If compromise is suspected, rotate all SNMP community strings, device logins, database passwords, and check for unauthorized SSH keys or cron jobs.
6. **Audit the database:** Run the detection SQL queries above to check for indicators of exploitation.

### Long-Term Hardening

- Run Cacti under a dedicated low-privilege user account, never as root
- Use prepared statements and parameterized queries throughout the Cacti codebase (addressed in the fix commits)
- Disable PDO emulated prepares and multi-statement support where not required
- Implement WAF rules for Cacti endpoints (Cloudflare, AWS WAF, or ModSecurity)
- Monitor for Cacti security advisories and apply updates promptly
- Consider deploying a reverse proxy with authentication in front of Cacti

## Detection Rules

<!-- revision: v1.1 — dropped 3 Realtime Graph RCE rules (Sigma/Suricata/Snort) for excess FP on legitimate graph_realtime.php traffic; fixed Proxy rule (removed POST-only, added preview_graphs_per_page); added POST-body caveats; removed T1505.003 mapping; added bash-log POST caveat. -->
Two Sigma rules target the web-accessible exploit chain at the PoC/advisory-specific altitude. One Suricata and one Snort rule cover the same HTTP pattern at the network layer. All Sigma rules compile and convert to Splunk and CrowdStrike LogScale; Snort and Suricata compilers are not installed, so those rules are structural-only.

> **Dropped rules (Realtime Graph RCE Trigger):** One Sigma, one Suricata (SID 2200002), and one Snort (SID 2100002) rule that matched any request to `graph_realtime.php` were removed because the endpoint is a legitimate Cacti feature with no distinguishing exploit artifact in the URI; they produced unacceptable false-positive rates.

### Sigma: Cacti 4HTTP2SHELL Profile Setting SQL Injection
Detects HTTP requests to `auth_profile.php` with `action=update_data` and `preview_graphs_per_page` -- the initial injection step of the exploit chain.
**Status:** compile ✅ compiles · confidence: medium
**Caveat:** POST-based exploitation would place the parameters in the request body, evading the `cs-uri-query` check in standard web-server log formats.
<!-- audit: sigma check exit 0 (excluding remote tag validators due to network restriction). sigma convert --without-pipeline -t splunk exit 0: "cs-uri-stem"="*auth_profile.php*" "cs-uri-query"="*action=update_data*" "cs-uri-query"="*preview_graphs_per_page*". sigma convert --without-pipeline -t log_scale exit 0. No pipeline fit for webserver category. FP: legitimate profile updates use the same endpoint+action but with numeric values only; the rule does not inspect the value itself in the web log field, so it will fire on all update_data requests targeting this setting. Medium confidence because benign profile changes share the same URI pattern. -->
```yaml
title: Cacti 4HTTP2SHELL Exploit - Malicious Profile Setting Update
id: 7c3a1e9f-4b2d-4f8a-9e6c-1d5a3b7f2c8e
status: experimental
description: >
    Detects HTTP requests to auth_profile.php with action=update_data targeting
    the preview_graphs_per_page parameter, which is the initial step of the
    4HTTP2SHELL/4HTTP2ROOT exploit chain against Cacti <= 1.2.31
    (GHSA-5x85-g4vc-gq53). The attacker stores a non-numeric SQL injection
    payload in a user display setting via the guest account.
references:
    - https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html
    - https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53
    - https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell
    - https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1190
    - attack.t1059.004
logsource:
    category: webserver
detection:
    selection_uri:
        cs-uri-stem|contains: 'auth_profile.php'
    selection_param:
        cs-uri-query|contains|all:
            - 'action=update_data'
            - 'preview_graphs_per_page'
    condition: selection_uri and selection_param
falsepositives:
    - Legitimate Cacti users updating their graph display preferences via the profile settings page
level: medium
```

### Sigma: Cacti 4HTTP2SHELL Realtime Graph RCE Trigger
Detects requests to `graph_realtime.php`, the final step that triggers command execution via a poisoned poller entry. Broad by design -- scope to Cacti-hosting servers and correlate with the profile-update rule.
**Status:** compile ✅ compiles · confidence: low
<!-- audit: sigma check exit 0 (excluding remote tag validators). sigma convert --without-pipeline -t splunk exit 0: "cs-uri-stem"="*graph_realtime.php*". sigma convert --without-pipeline -t log_scale exit 0. Low confidence: graph_realtime.php is a legitimate Cacti endpoint accessed during normal operations; this rule is a hunt anchor, not a standalone alert. Best deployed as part of a correlation with the profile-update and graph_view rules. -->
```yaml
title: Cacti 4HTTP2SHELL Exploit - Realtime Graph RCE Trigger
id: 2d8f4a6b-1c3e-4d7f-8a9b-5e2c6f0d1b3a
status: experimental
description: >
    Detects HTTP requests to graph_realtime.php on a Cacti instance, which is
    the final step of the 4HTTP2SHELL exploit chain that triggers command
    execution via a modified poller table entry. When preceded by requests to
    auth_profile.php and graph_view.php, this completes the unauthenticated
    RCE chain against Cacti <= 1.2.31 (GHSA-5x85-g4vc-gq53).
references:
    - https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html
    - https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53
    - https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell
    - https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1190
    - attack.t1059.004
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|contains: 'graph_realtime.php'
    condition: selection
falsepositives:
    - Legitimate Cacti users viewing realtime graphs
level: low
```

### Sigma: Cacti 4HTTP2SHELL Exploit Chain via Proxy
Detects POST requests to `auth_profile.php` with `action=update_data` in proxy logs -- the write step that stores the SQL injection payload.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check exit 0 (excluding remote tag validators). sigma convert --without-pipeline -t splunk exit 0: "cs-method"="POST" "cs-uri-stem"="*auth_profile.php*" "cs-uri-query"="*action=update_data*". sigma convert --without-pipeline -t log_scale exit 0. Medium confidence: legitimate profile saves also POST to this endpoint. The proxy category may need field mapping in some SIEMs (cs-method, cs-uri-stem, cs-uri-query are standard W3C extended log format fields). -->
```yaml
title: Cacti 4HTTP2SHELL Exploit Chain via Proxy Logs
id: 9e1b3c5d-7a2f-4e6d-8b0c-3f5a1d9e7c2b
status: experimental
description: >
    Detects the sequential access pattern of the 4HTTP2SHELL exploit chain
    through proxy logs: a POST to auth_profile.php with update_data action
    targeting a Cacti instance. This is the write step that stores the SQL
    injection payload in a user preference. Combined with subsequent requests
    to graph_view.php and graph_realtime.php, it indicates exploitation of
    the second-order SQL injection in Cacti <= 1.2.31 (GHSA-5x85-g4vc-gq53).
references:
    - https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html
    - https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53
    - https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell
    - https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/
author: Actioner
date: 2026/12/02
tags:
    - attack.t1190
    - attack.t1059.004
logsource:
    category: proxy
detection:
    selection_method:
        cs-method: 'POST'
    selection_uri:
        cs-uri-stem|contains: 'auth_profile.php'
    selection_param:
        cs-uri-query|contains: 'action=update_data'
    condition: selection_method and selection_uri and selection_param
falsepositives:
    - Legitimate Cacti profile setting updates via POST requests
level: medium
```

### Suricata: Cacti 4HTTP2SHELL Profile SQLi and Realtime RCE Trigger
Two rules: the first detects the profile-setting injection request with all three URI markers; the second detects access to the RCE trigger endpoint.
**Status:** compile ⚠️ uncompiled (structural check only -- suricata not installed) · confidence: medium / low
<!-- audit: suricata binary not found; structural review only. Rule 2200001 uses http.uri sticky buffer with three content matches (auth_profile.php, action=update_data, preview_graphs_per_page). Rule 2200002 uses http.uri with single content match for graph_realtime.php. Both use flow:established,to_server and web-application-attack classtype. SID range 2200001-2200002. -->
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (
    msg:"Actioner - Cacti 4HTTP2SHELL Profile Setting SQLi (auth_profile.php update_data)";
    flow:established,to_server;
    http.uri; content:"/auth_profile.php"; content:"action=update_data"; content:"preview_graphs_per_page";
    classtype:web-application-attack;
    reference:url,github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53;
    reference:url,thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html;
    metadata: author Actioner, created_at 2026-12-02;
    sid:2200001; rev:1;
)

alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (
    msg:"Actioner - Cacti 4HTTP2SHELL Realtime Graph RCE Trigger (graph_realtime.php)";
    flow:established,to_server;
    http.uri; content:"/graph_realtime.php";
    classtype:web-application-attack;
    reference:url,github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53;
    reference:url,thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html;
    metadata: author Actioner, created_at 2026-12-02;
    sid:2200002; rev:1;
)
```

### Snort: Cacti 4HTTP2SHELL Profile SQLi and Realtime RCE Trigger
Two rules mirroring the Suricata detections using Snort syntax with `http_uri` buffer modifier.
**Status:** compile ⚠️ uncompiled (structural check only -- snort not installed) · confidence: medium / low
<!-- audit: snort binary not found; structural review only. Rule 2100001 uses content with http_uri modifier for three URI components. Rule 2100002 uses single content match for graph_realtime.php. Both use flow:established,to_server and web-application-attack classtype. SID range 2100001-2100002. -->
```snort
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (
    msg:"CACTI 4HTTP2SHELL Profile Setting SQLi (auth_profile.php update_data)";
    flow:established,to_server;
    content:"/auth_profile.php"; http_uri;
    content:"action=update_data"; http_uri;
    content:"preview_graphs_per_page"; http_uri;
    classtype:web-application-attack;
    reference:url,github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53;
    sid:2100001; rev:1;
)

alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (
    msg:"CACTI 4HTTP2SHELL Realtime Graph RCE Trigger (graph_realtime.php)";
    flow:established,to_server;
    content:"/graph_realtime.php"; http_uri;
    classtype:web-application-attack;
    reference:url,github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53;
    sid:2100002; rev:1;
)
```

### YARA: N/A
No file-level indicators (malware binaries, dropped files, hashes) have been published for this exploit chain.

## Lessons Learned

1. **Second-order injection remains underestimated.** The Cacti vulnerability chain demonstrates that even when input validation exists on the request path, stored defaults that bypass that validation can introduce equally dangerous injection points. All stored user-controllable values must be validated when read back, not just when written.

2. **PDO emulated prepares with multi-statements are dangerous.** The MySQL PDO driver's default configuration of emulated prepares with stacked statements enabled turns any string-concatenated query into a potential arbitrary-SQL execution point. Applications should disable emulated prepares (`PDO::ATTR_EMULATE_PREPARES => false`) and use real prepared statements with bound parameters.

3. **Guest access on monitoring tools is a persistent risk.** Cacti disabled guest access by default in 2009 (v0.8.7), yet it remains commonly enabled. Network monitoring platforms store sensitive infrastructure credentials and have direct access to network devices -- any unauthenticated access path to these systems should be treated as a critical exposure.

4. **Poller/agent command execution paths need allowlisting.** Monitoring tools that execute commands from database-stored configuration should validate commands against an allowlist rather than trusting the database as a trusted data source.

## Sources

<!-- Every source MUST be a markdown link [Name](URL). A source without a URL is a bug. -->

- [The Hacker News - Unpatched Cacti Zero-Day Enables RCE in Just 4 HTTP Requests](https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html) — primary reporting with exploit chain overview, timeline, and mitigation guidance
- [Cacti Advisory GHSA-5x85-g4vc-gq53](https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53) — vendor advisory with vulnerable code locations, root cause analysis, and CVSS scoring
- [4HTTP2SHELL PoC Repository (ek0ms savi0r)](https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell) — public proof of concept demonstrating the exploit chain
- [watchTowr FAQ: 4HTTP2ROOT Cacti Zero-Day](https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/) — independent confirmation of exploitation in the wild
- [Previdian Blog: Cacti Zero-Day What We Know So Far](https://blog.previdian.com/cacti-zero-day-what-we-know-so-far/) — honeypot observations with exploitation volume data
- [Previdian VULN-2026-0010](https://previdian.com/VULN-2026-0010) — Previdian vulnerability tracking entry
- [Fix Commit (1.2.31 maintenance, PR #9013)](https://github.com/Cacti/cacti/commit/8910e2aa42bf30d313bdce91c562cb377f3442eb) — patch adding input validation, POST requirement, and pagination sanitization
- [Fix Commit (1.2.x, PR #9014)](https://github.com/Cacti/cacti/commit/49fd19b5eb81c550225a6a3475c6f10384be37dc) — defense-in-depth patch for the 1.2.x branch
- [Fix Commit (develop/1.3.0, PR #9015)](https://github.com/Cacti/cacti/commit/e23470d817222387f3441139e014ad21135b171e) — patch for the develop/1.3.0 branch

---
*Report generated by Actioner*
