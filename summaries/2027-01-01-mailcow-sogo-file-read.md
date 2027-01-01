# Technical Analysis Report: mailcow/SOGo Unauthenticated File Read — SOPE WOResourceRequestHandler Path Traversal (2027-01-01)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2027-01-01
Version: 1.0
<!-- revision: promoted from DRAFT to 1.0 after critic review -->

## Executive Summary

An unauthenticated file read vulnerability in the SOPE framework's `WOResourceRequestHandler` (CVE-2026-160795) is being actively exploited against mailcow email servers that ship SOGo as their default webmail, CalDAV, and ActiveSync interface. The vulnerability allows any unauthenticated attacker to read arbitrary files from the SOGo container by sending crafted HTTP requests with URL-encoded path traversal sequences — including encoded backslashes (`%5c`, `%255c`), null bytes (`%00`), and encoded directory traversal (`%2f..%2f`, `%252f..%252f`). The most critical consequence is exposure of the Dovecot master credential, which grants full read/write access to every mailbox on the server.

The mailcow project confirmed active exploitation on December 28, 2026 and released mailcow 2026-12b with a cherry-picked upstream fix (Alinto/sope commit `3f9f2e9`) after the upstream SOGo project had not yet shipped a release containing the fix despite the patch being public for over three weeks. The vulnerability resides in the `WOResourceRequestHandler.m` file in SOPE, where resource names containing `/` or `\` characters were not validated before being passed to the resource manager, allowing path traversal outside the intended resource directories. All mailcow installations with SOGo enabled (the default configuration) running versions prior to 2026-12b are affected.

## Background: mailcow and SOGo

mailcow is a widely-used open-source Docker-based mail server suite that bundles Postfix (SMTP), Dovecot (IMAP/POP3), Rspamd (spam filtering), SOGo (webmail/groupware), and nginx (reverse proxy). SOGo, maintained by Alinto, provides the web-facing groupware interface including webmail, CalDAV, CardDAV, and ActiveSync services. SOGo is built on the SOPE (Skyrix Object Publishing Environment) framework, an Objective-C web application framework. The SOGo web interface is typically exposed publicly at the `/SOGo/` path through the nginx reverse proxy and is enabled by default in mailcow installations.

SOGo authenticates to Dovecot using an internal "master user" credential that allows it to access any mailbox on behalf of any user. By default, mailcow auto-generates this credential each time the Dovecot container restarts. However, administrators can also set a static master password via the `DOVECOT_MASTER_PASS` variable in `mailcow.conf`. Exposure of either credential type grants full mailbox access to every account on the server.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-11-04 | SOGo 5.12.13 released (fixes the separate CVE-2026-160955, an authenticated path traversal via draft names) |
| 2026-11-24 | SOGo 5.12.14 released (latest upstream SOGo release as of the attack) |
| 2026-12-09 | SOPE patch (commit `3f9f2e9`) authored by QHivert on GitHub — fixes unauthenticated path traversal in `WOResourceRequestHandler` |
| 2026-12-16 | mailcow 2026-12 released (does not contain SOPE fix) |
| 2026-12-17 | mailcow 2026-12a released (does not contain SOPE fix) |
| 2026-12-28 | mailcow 2026-12b released — cherry-picks SOPE fix via PR #7866; project warns of active exploitation |
| 2026-12-28 | VulnCheck CNA team assigns CVE-2026-160795 and links it to the fix |
| 2026-12-29 | The Hacker News publishes article: "mailcow Warns of Attacks Targeting SOGo Flaw That Can Expose Every Mailbox on a Server" |

## Root Cause: SOPE WOResourceRequestHandler Path Traversal (CWE-22)

The vulnerability (CVE-2026-160795) resides in `WOResourceRequestHandler.m` in the SOPE framework. The `_handleWebServerResourcesRequest:` method accepts a resource name from the HTTP request URI and passes it directly to GNUstep's resource manager (`pathForResourceNamed:inFramework:languages:`) without validating whether the name contains path separator characters.

An attacker can supply a resource name containing `/` or `\` characters (or URL-encoded equivalents) to escape the intended `WebServerResources` directory and traverse the container's filesystem. Because the nginx reverse proxy in mailcow performs URL normalization, attackers use various encoding layers to bypass normalization:

- **Single-encoded backslash:** `%5c` (decoded by the application as `\`)
- **Double-encoded backslash:** `%255c` (decoded first to `%5c` by the proxy, then to `\` by the application)
- **Null byte injection:** `%00` (truncates path validation in some code paths)
- **Single-encoded forward slash:** `%2f` (bypasses path segment parsing)
- **Double-encoded forward slash:** `%252f` (decoded in two stages)
- **Encoded dot-dot sequences:** `%2e%2e`, `%252e%252e` (bypass literal `..` checks)

The fix (Alinto/sope commit `3f9f2e9`) adds a helper function `_isUnsafeResourcePathComponent()` that rejects any resource name containing `/` or `\`, or equal to `.` or `..`:

```objc
static BOOL _isUnsafeResourcePathComponent(NSString *_component) {
  if ([_component length] == 0)
    return NO;
  if ([_component rangeOfString:@"/"].location != NSNotFound)
    return YES;
  if ([_component rangeOfString:@"\\"].location != NSNotFound)
    return YES;
  return ([_component isEqualToString:@"."]
          || [_component isEqualToString:@".."]);
}
```

When an unsafe resource name is detected, `resourcePath` is set to `nil`, preventing the file read entirely.

## Technical Analysis of the Malicious Payload

### Attack Vector

The attack targets the SOGo `WebServerResources` handler, accessible via the public `/SOGo/` URL path through the mailcow nginx reverse proxy. The attacker sends an unauthenticated HTTP GET request with an encoded path traversal sequence in the resource name portion of the URL. No authentication cookies, tokens, or session identifiers are required.

### Exploitation Path to Dovecot Master Credentials

1. **Initial Access:** Attacker sends a crafted HTTP request to the public SOGo endpoint (e.g., <!-- revision: defanged protocol from https:// to hxxps:// -->
`hxxps://mail.target[.]com/SOGo/WebServerResources/%252f..%252f..%252f..%252fetc/dovecot/master-users`) with encoded path traversal to read files from the SOGo container filesystem.
2. **Credential Extraction:** The SOGo container stores the Dovecot master credential in its configuration. The attacker reads this file to obtain the master user password.
3. **Mailbox Access:** Using the Dovecot master credential, the attacker authenticates via IMAP (port 993/143) as the master user on behalf of any mailbox account, gaining full read/write access to all email on the server.

### nginx Workaround Rules (Published by mailcow)

The mailcow project published nginx workaround rules that reveal the exact exploit patterns the project observed. These rules (credited to TeamAggroDEV) provide valuable detection signatures:

```nginx
# Rule 1: Block encoded backslashes and null bytes
if ($request_uri ~* "^[^?]*(\x5c|%5c|%255c|%00)") { return 403; }

# Rule 2: Block encoded dot-dot directory traversal sequences
if ($request_uri ~* "^[^?]*(/|%2f|%252f)(\.|%2e|%252e){2}(/|%2f|%252f|;|\?|$)") { return 403; }

# Rule 3: Block encoded forward slashes early in path
if ($request_uri ~* "^/*[^/?]*(%2f|%252f)") { return 403; }
```

These rules explicitly target single-encoded, double-encoded, and raw path traversal characters in the URI before the query string, confirming that attackers use multiple encoding layers to bypass standard URL normalization.

## Indicators of Compromise (IOCs)

### URL Patterns (Defanged for Reporting)

| Pattern | Description |
|---------|-------------|
| `/SOGo/WebServerResources/` + `%5c` | Single-encoded backslash traversal |
| `/SOGo/WebServerResources/` + `%255c` | Double-encoded backslash traversal |
| `/SOGo/WebServerResources/` + `%00` | Null byte injection |
| `/SOGo/WebServerResources/` + `%2f..%2f` | Encoded forward slash + dot-dot traversal |
| `/SOGo/WebServerResources/` + `%252f..%252f` | Double-encoded forward slash + dot-dot traversal |
| `/SOGo/WebServerResources/` + `%2e%2e` | Encoded dot-dot traversal |

### Affected Container Images

| Container | Vulnerable | Fixed |
|-----------|-----------|-------|
| sogo-mailcow | `ghcr[.]io/mailcow/sogo:5.12.14-1` | `ghcr[.]io/mailcow/sogo:5.12.14-2` |
| dovecot-mailcow | `ghcr[.]io/mailcow/dovecot:2.3.21.1-6` | `ghcr[.]io/mailcow/dovecot:2.3.21.1-7` |

### Version Information

- **Vulnerable:** mailcow through 2026-12a (all installations with SOGo enabled)
- **Fixed:** mailcow 2026-12b
- **Upstream framework:** SOPE — fix in commit `3f9f2e9`, not yet shipped in a SOGo release as of 2026-12-29
- **CVE:** CVE-2026-160795 (SOPE `WOResourceRequestHandler` path traversal file read)
- **Related CVE:** CVE-2026-160955 (separate authenticated path traversal via mail draft name, fixed in SOGo 5.12.13)
- **Related CVE:** CVE-2026-8496 (earlier zero-click SOGo flaw, fixed in SOGo 5.12.8)

### Log Signatures to Hunt For

In nginx access logs, look for requests to `/SOGo/` paths containing any of:
- `%5c` or `%255c` (encoded backslash)
- `%00` (null byte)
- `%2f` or `%252f` followed by `..` (encoded directory traversal)
- `%2e%2e` or `%252e%252e` (encoded dot-dot)
- Requests returning 200 to `WebServerResources` paths that contain traversal sequences

In Dovecot logs, look for:
- Master user authentication from unexpected source IPs (not localhost or the SOGo container IP)
- Unusual patterns of master user logins across many different mailboxes in a short time window

## MITRE ATT&CK Mapping

| Technique ID | Technique Name | Relevance |
|-------------|---------------|-----------|
| T1190 | Exploit Public-Facing Application | Exploitation of SOGo web interface path traversal to gain unauthenticated file read |
| T1083 | File and Directory Discovery | Traversing the SOGo container filesystem to locate credential files |
| T1552.001 | Unsecured Credentials: Credentials In Files | Reading the Dovecot master credential file from the container filesystem |
<!-- revision: changed T1078.001 to T1078.003 — Dovecot master credential is a local/service account, not a default account -->
| T1078.003 | Valid Accounts: Local Accounts | Using the extracted Dovecot master credential (a local service account) to authenticate as any mailbox user |

## Impact Assessment

### Severity: CRITICAL

- **Confidentiality:** Complete compromise. The Dovecot master credential grants read access to every email in every mailbox on the server.
- **Integrity:** High. With master user access, attackers can read, modify, and delete emails across all accounts.
- **Availability:** Moderate. While the vulnerability itself does not cause denial of service, attackers with master credentials could delete mailbox contents.

### Scope

- All mailcow installations with SOGo enabled (the default configuration) running versions through 2026-12a are vulnerable.
- The vulnerability is in the upstream SOPE framework, meaning non-mailcow SOGo deployments may also be affected if they expose the WebServerResources handler.
- mailcow is a popular open-source mail server suite used by hosting providers, small-to-medium businesses, and self-hosted email administrators.

### Exploitation Complexity

- **Attack Complexity:** Low — the exploit requires only an HTTP request with no authentication
- **Privileges Required:** None — fully unauthenticated
- **User Interaction:** None
- **Weaponization Difficulty:** Very low — the nginx workaround rules published by the project reveal the exact encoding patterns needed

## Detection & Remediation

### Immediate Remediation

1. **Update to mailcow 2026-12b:** Run `./update.sh` in the `mailcow-dockerized` directory. This is the only complete fix.
2. **Rotate master credentials:** If `DOVECOT_MASTER_PASS` is set in `mailcow.conf`, change it immediately after updating and run `docker compose up -d`. Auto-generated credentials (the default) are rotated automatically on container restart.
3. **Audit Dovecot authentication logs:** Review for master user logins from unexpected sources, especially any external IP addresses.
4. **Review mailbox access patterns:** Check for signs of mass mailbox enumeration or bulk email access.

### Temporary Mitigations (If Immediate Update Is Not Possible)

1. **Disable SOGo:** Set `SKIP_SOGO=y` in `mailcow.conf` and run `docker compose up -d`. This disables webmail, CalDAV, CardDAV, and ActiveSync.
2. **Apply nginx workaround:** Create `data/conf/nginx/site.sogo-workaround.custom` with the blocking rules from the release notes and run `docker compose restart`.

### Detection Strategy

Deploy the detection rules below at the network perimeter (Suricata/Snort) and in web server log analysis (Sigma) to detect exploitation attempts. The rules target the specific encoding patterns revealed by the nginx workaround rules published by the mailcow project.

## Detection Rules

Eight detection rules (2 Sigma, 6 Suricata, plus 2 Snort structural) target the distinctive path traversal encoding patterns used to exploit CVE-2026-160795. The primary detection artifacts are the encoded backslash, null byte, and directory traversal sequences in HTTP requests to SOGo endpoints. All rules are specific to the SOGo `/SOGo/` path prefix, reducing false positives from generic path traversal scanners.

> **Sigma compilation note:** Sigma rules were validated with `sigma convert --without-pipeline`, which confirms syntax correctness and backend convertibility but does not verify field-name mapping for a specific SIEM pipeline. Deployers should test with their target pipeline (e.g., `splunk_cim_dm`, `ecs_windows`) to confirm field names resolve correctly.

### Sigma: SOGo Unauthenticated Path Traversal via Encoded Sequences

Detects HTTP requests to SOGo endpoints containing encoded path traversal sequences (backslashes, null bytes, double-encoded slashes, dot-dot sequences) characteristic of CVE-2026-160795 exploitation. **Caveat:** Requires web server logs that preserve the raw (non-normalized) URI; some web servers log the decoded URI, which would not match the encoded patterns.

<!-- audit: compile-status ✅ (sigma convert --without-pipeline -t splunk exit 0, sigma convert --without-pipeline -t log_scale exit 0); sigma check could not run due to MITRE ATT&CK data fetch blocked by proxy (403); rule structure validated via successful Splunk and LogScale conversion; webserver logsource uses cs-uri-stem field; detection uses contains modifier for encoded pattern matching; 10 encoded pattern variants cover single-encoded, double-encoded, and combined traversal forms derived from the mailcow nginx workaround rules -->

compile-status: ✅ compiles | confidence: high

```yaml
title: SOGo Unauthenticated Path Traversal via Encoded Sequences (CVE-2026-160795)
id: 8f1a2b3c-4d5e-6f7a-8b9c-0d1e2f3a4b5c
status: experimental
description: >
    Detects HTTP requests to SOGo web endpoints containing encoded path
    traversal sequences used to exploit CVE-2026-160795, an unauthenticated
    file read in the SOPE WOResourceRequestHandler. Attackers use URL-encoded
    backslashes (%5c, %255c), null bytes (%00), and encoded directory traversal
    (%2f..%2f, %252f..%252f) to read files from the SOGo container, including
    Dovecot master credentials that grant access to every mailbox on the server.
references:
    - https://github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b
    - https://github.com/mailcow/mailcow-dockerized/pull/7866
    - https://github.com/Alinto/sope/commit/3f9f2e9
    - https://thehackernews.com/2026/12/mailcow-warns-of-attacks-targeting-sogo.html
author: Actioner
date: 2027/01/01
tags:
    - attack.t1190
    - attack.t1083
    - attack.t1552.001
logsource:
    category: webserver
detection:
    selection_sogo_endpoint:
        cs-uri-stem|contains:
            - '/SOGo/'
            - '/sogo/'
    selection_traversal_encoded:
        cs-uri-stem|contains:
            - '%5c'
            - '%255c'
            - '%00'
            - '%252f'
            - '%2f..'
            - '..%2f'
            - '%252f..'
            - '..%252f'
            - '%2e%2e'
            - '%252e%252e'
    condition: selection_sogo_endpoint and selection_traversal_encoded
falsepositives:
    - Legitimate SOGo URLs containing URL-encoded characters (unlikely to contain backslash or null byte encodings)
    - Web vulnerability scanners performing authorized penetration testing
level: high
```

### Sigma: SOGo WebServerResources Path Traversal Attempt

Detects HTTP requests targeting the SOGo WebServerResources handler with path traversal characters, targeting the specific vulnerable code path in SOPE. **Caveat:** The `WebServerResources` keyword narrows the detection significantly; some exploitation attempts may use other SOGo handler paths.

<!-- audit: compile-status ✅ (sigma convert --without-pipeline -t splunk exit 0, sigma convert --without-pipeline -t log_scale exit 0); sigma check could not run due to MITRE ATT&CK data fetch blocked by proxy (403); rule structure validated via successful Splunk and LogScale conversion; triple condition (SOGo path + WebServerResources + traversal) provides high specificity; catches both decoded (..) and encoded (%5c, %00) traversal indicators -->

compile-status: ✅ compiles | confidence: high

```yaml
title: SOGo WebServerResources Path Traversal Attempt (CVE-2026-160795)
id: 9a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d
status: experimental
description: >
    Detects HTTP requests targeting the SOGo WebServerResources handler with
    path components containing directory traversal characters (backslash or
    dot-dot sequences). This targets the specific vulnerable code path in
    SOPE WOResourceRequestHandler where resource names containing / or \
    were not validated, allowing reads outside the resource directories.
    The fix (Alinto/sope commit 3f9f2e9) rejects resource names with these
    characters. This rule complements the encoded-sequence rule by catching
    traversal in decoded or partially decoded form in logs that normalize URIs.
references:
    - https://github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b
    - https://github.com/Alinto/sope/commit/3f9f2e9
    - https://thehackernews.com/2026/12/mailcow-warns-of-attacks-targeting-sogo.html
author: Actioner
date: 2027/01/01
tags:
    - attack.t1190
    - attack.t1083
logsource:
    category: webserver
detection:
    selection_sogo:
        cs-uri-stem|contains:
            - '/SOGo/'
            - '/sogo/'
    selection_webserverresources:
        cs-uri-stem|contains: 'WebServerResources'
    selection_traversal:
        cs-uri-stem|contains:
            - '..'
            - '%5c'
            - '%00'
    condition: selection_sogo and selection_webserverresources and selection_traversal
falsepositives:
    - Authorized penetration testing tools scanning SOGo endpoints
level: high
```

### Suricata: SOGo Path Traversal via Encoded Sequences (CVE-2026-160795)

Network-level detection for HTTP requests to SOGo endpoints containing encoded path traversal patterns. Six rules cover the three categories from the nginx workaround: encoded backslashes, null bytes, and encoded directory traversal. **Caveat:** Uses `http.uri.raw` to inspect the unnormalized URI; requires Suricata positioned to see traffic to the mailcow nginx proxy.

<!-- audit: compile-status ✅ compiles (suricata -T exit 0, Suricata 7.0.3); 6 rules covering: sid:2200001 encoded backslash %5c, sid:2200002 double-encoded backslash %255c, sid:2200003 null byte %00, sid:2200004 encoded dot-dot %2f..%2f, sid:2200005 double-encoded dot-dot %252f + .., sid:2200006 double-encoded forward slash %252f; all use http.uri.raw for raw URI inspection; nocase modifier applied to /SOGo/ and encoded patterns; flow:established,to_server present on all rules -->

compile-status: ✅ compiles | confidence: high

```
# Suricata rules for SOGo/SOPE unauthenticated path traversal (CVE-2026-160795)
# Detects encoded path traversal sequences targeting SOGo endpoints in mailcow

# Rule 1: Encoded backslash in SOGo request URI (matches nginx workaround rule 1)
alert http any any -> $HOME_NET any (msg:"Actioner - SOGo Path Traversal via Encoded Backslash (CVE-2026-160795)"; flow:established,to_server; http.uri.raw; content:"/SOGo/"; nocase; content:"%5c"; nocase; classtype:web-application-attack; reference:url,github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b; reference:cve,2026-160795; metadata:author Actioner, created_at 2027-01-01, affected_product mailcow_SOGo; sid:2200001; rev:1;)

# Rule 2: Double-encoded backslash in SOGo request URI
alert http any any -> $HOME_NET any (msg:"Actioner - SOGo Path Traversal via Double-Encoded Backslash (CVE-2026-160795)"; flow:established,to_server; http.uri.raw; content:"/SOGo/"; nocase; content:"%255c"; nocase; classtype:web-application-attack; reference:url,github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b; reference:cve,2026-160795; metadata:author Actioner, created_at 2027-01-01, affected_product mailcow_SOGo; sid:2200002; rev:1;)

# Rule 3: Null byte injection in SOGo request URI
alert http any any -> $HOME_NET any (msg:"Actioner - SOGo Path Traversal via Null Byte Injection (CVE-2026-160795)"; flow:established,to_server; http.uri.raw; content:"/SOGo/"; nocase; content:"%00"; classtype:web-application-attack; reference:url,github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b; reference:cve,2026-160795; metadata:author Actioner, created_at 2027-01-01, affected_product mailcow_SOGo; sid:2200003; rev:1;)

# Rule 4: Encoded directory traversal (dot-dot) targeting SOGo (matches nginx workaround rule 2)
alert http any any -> $HOME_NET any (msg:"Actioner - SOGo Path Traversal via Encoded Dot-Dot Sequence (CVE-2026-160795)"; flow:established,to_server; http.uri.raw; content:"/SOGo/"; nocase; content:"%2f..%2f"; nocase; fast_pattern; classtype:web-application-attack; reference:url,github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b; reference:cve,2026-160795; metadata:author Actioner, created_at 2027-01-01, affected_product mailcow_SOGo; sid:2200004; rev:1;)

# Rule 5: Double-encoded directory traversal targeting SOGo
alert http any any -> $HOME_NET any (msg:"Actioner - SOGo Path Traversal via Double-Encoded Dot-Dot Sequence (CVE-2026-160795)"; flow:established,to_server; http.uri.raw; content:"/SOGo/"; nocase; content:"%252f"; nocase; content:".."; distance:0; classtype:web-application-attack; reference:url,github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b; reference:cve,2026-160795; metadata:author Actioner, created_at 2027-01-01, affected_product mailcow_SOGo; sid:2200005; rev:1;)

# Rule 6: Double-encoded forward slash in SOGo path (matches nginx workaround rule 3)
alert http any any -> $HOME_NET any (msg:"Actioner - SOGo Path Traversal via Encoded Forward Slash in Path (CVE-2026-160795)"; flow:established,to_server; http.uri.raw; content:"/SOGo/"; nocase; content:"%252f"; nocase; classtype:web-application-attack; reference:url,github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b; reference:cve,2026-160795; metadata:author Actioner, created_at 2027-01-01, affected_product mailcow_SOGo; sid:2200006; rev:1;)
```

<!-- revision: added SID overlap deployment note per critic -->
> **Deployment note — SID overlap:** SID 2200005 (double-encoded dot-dot) and SID 2200006 (double-encoded forward slash) overlap: every URI that triggers 2200005 will also fire 2200006 because both match on `%252f` within a `/SOGo/` request, but 2200005 additionally requires `..` after `%252f`. Operators can suppress SID 2200006 when SID 2200005 fires on the same flow, or threshold SID 2200006 if alert volume is a concern.

### Snort: SOGo Path Traversal via Encoded Sequences (CVE-2026-160795)

Snort equivalents of the Suricata rules using underscore-notation sticky buffers. **Caveat:** Uses `http_raw_uri` for raw URI inspection to avoid normalization of traversal sequences.

<!-- audit: compile-status ⚠️ uncompiled (structural check only — snort not installed); two rules use http_raw_uri for raw URI matching; content matches for /SOGo/ and encoded traversal patterns; flow:established,to_server present; sid range 2100001-2100002; msg prefixed with Actioner -->
<!-- revision: capped confidence to medium (uncompiled); fixed SID 2100001 msg to match content (removed "or Null Byte" — rule only matches %5c) -->

compile-status: ⚠️ uncompiled (structural check only) | confidence: medium

```
# Snort rules for SOGo/SOPE unauthenticated path traversal (CVE-2026-160795)

alert tcp any any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - SOGo Path Traversal via Encoded Backslash in SOGo URI (CVE-2026-160795)"; flow:established,to_server; content:"/SOGo/"; nocase; http_raw_uri; content:"%5c"; nocase; http_raw_uri; classtype:web-application-attack; reference:url,github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b; reference:cve,2026-160795; sid:2100001; rev:1;)

alert tcp any any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - SOGo Path Traversal via Encoded Directory Traversal (CVE-2026-160795)"; flow:established,to_server; content:"/SOGo/"; nocase; http_raw_uri; content:"%2f..%2f"; nocase; http_raw_uri; classtype:web-application-attack; reference:url,github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b; reference:cve,2026-160795; sid:2100002; rev:1;)
```

## Lessons Learned

1. **Upstream patch lag creates exploitation windows.** The SOPE patch was public on GitHub for over three weeks before the mailcow project cherry-picked it. The upstream SOGo project (Alinto) had not shipped a release containing the fix, leaving a prolonged exposure window during which attackers began exploitation. This pattern — where a fix is committed but not released — is a recurring problem in open-source dependency chains.

2. **Internal service credentials must be treated as crown jewels.** The Dovecot master credential pattern (one credential grants access to all mailboxes) means that a single file read from the SOGo container escalates to full compromise of every email account. Segmenting internal credentials and restricting their acceptance to specific container IPs (as mailcow 2026-12b now does) limits the blast radius.

3. **nginx workaround rules are a double-edged sword.** Publishing the exact regex patterns that block exploitation also reveals to attackers exactly which encoding sequences will work against unpatched systems. While transparency helps defenders deploy mitigations quickly, it also lowers the exploitation bar for attackers who can simply read the patterns.

4. **Path traversal via URL encoding bypass is a persistent vulnerability class.** The combination of multiple URL decoding stages (proxy, application server, framework) creates opportunities for encoding-based bypasses. The mailcow nginx workaround rules had to cover single-encoded (`%5c`), double-encoded (`%255c`), and combined forms — demonstrating that encoding-layer confusion remains a reliable attack technique.

## Sources

- [The Hacker News: mailcow Warns of Attacks Targeting SOGo Flaw](https://thehackernews.com/2026/12/mailcow-warns-of-attacks-targeting-sogo.html)
- [mailcow 2026-12b Release Notes](https://github.com/mailcow/mailcow-dockerized/releases/tag/2026-12b)
- [mailcow PR #7866: Apply SOPE fixes and restrict internal master login](https://github.com/mailcow/mailcow-dockerized/pull/7866)
- [Alinto/SOPE Commit 3f9f2e9: fix(ui): check the ressource name and path](https://github.com/Alinto/sope/commit/3f9f2e9)
- [VulnCheck Advisory: CVE-2026-160955 — SOGo path traversal via mail draft name](https://vulncheck.com/advisories/sogo-2.0.1-before-5.12.13-path-traversal-via-mail-draft-name)
- [mailcow Update Guide](https://docs.mailcow.email/maintenance/update/)
- [mailcow Dovecot Master Password Guide](https://docs.mailcow.email/manual-guides/Dovecot/u_e-dovecot-static_master/)
