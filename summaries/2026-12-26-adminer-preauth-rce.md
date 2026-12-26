# Technical Analysis Report: Adminer Pre-Auth RCE via PDO PostgreSQL NUL Byte (GHSA-ppcf-545x-q33p)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-26
Version: FINAL

## Executive Summary

A critical pre-authentication remote code execution vulnerability affects all versions of the Adminer database management tool through 6.3.3. An unauthenticated attacker who can reach Adminer's login page can execute arbitrary code on the server by exploiting a NUL byte injection in the PDO PostgreSQL connection string. The flaw carries a maintainer-assigned CVSS 3.1 score of 9.8 and has a working proof of concept. No CVE has been assigned; the primary identifier is GHSA-ppcf-545x-q33p.

The vulnerability arises because Adminer connects to a visitor-specified PostgreSQL host before checking the password. A NUL byte (`%00`) in the database name truncates the PDO connection string, causing the user-supplied username to be parsed as libpq connection options. By injecting the `sslkey` option, an attacker forces OpenSSL to load an attacker-supplied shared library, achieving code execution. The official Docker image (`latest` tag) still ships the vulnerable 6.3.2 version as of December 26, 2026. Version 6.3.4 fixes the issue. No in-the-wild exploitation has been publicly reported, but the low barrier to exploitation and public PoC make this urgent.

## Background: Adminer

Adminer is a popular, single-file PHP database management tool (formerly phpMinAdmin) supporting MySQL, MariaDB, PostgreSQL, SQLite, MS SQL, Oracle, Elasticsearch, MongoDB, and others. It is commonly deployed as a lightweight alternative to phpMyAdmin, often as a single PHP file or via its official Docker image (over 100 million pulls on Docker Hub). Its minimal footprint makes it attractive for development and production environments, but also means that a single vulnerability in the login flow exposes the entire server.

Adminer has a history of pre-authentication vulnerabilities: an unauthenticated code execution flaw in the MSSQL driver was fixed in July 2026, pre-auth SSRF flaws in Elasticsearch and ClickHouse drivers were fixed in September 2026, and CVE-2021-21311 (SSRF) has been in CISA's Known Exploited Vulnerabilities catalog since September 2025.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-25 | Adminer 6.3.4 released with fix; GHSA-ppcf-545x-q33p advisory published |
| 2026-12-25 | The Hacker News publishes article on the vulnerability |
| 2026-12-26 | Docker Hub `latest` tag still maps to 6.3.2 (vulnerable) |
| Prior week | Current Docker tags (6.3.2, 6.3.3) pushed before fix existed |

## Root Cause: Pre-Authentication PDO PostgreSQL Connection String Truncation

The vulnerability stems from two compounding issues in Adminer's authentication flow:

1. **Connection before authentication:** `auth.inc.php` (around line 252) opens a database connection to a visitor-specified server before checking the login password. The password is verified only after the connection succeeds, so a strong password does not prevent exploitation.

2. **Incomplete NUL byte sanitization:** `PgsqlDb::attach()` in `drivers/pgsql.inc.php` (lines 173-187) escapes quotes and backslashes in the database name but not NUL bytes. Version 6.3.1 added a NUL check to the plain `pgsql` extension variant (line 24) but NOT the PDO variant. The `?ext=pdo` request parameter selects the PDO code path when PHP has both extensions loaded.

The fix in 6.3.4 adds a NUL byte check to `PdoDb::dsn()` in `adminer/include/pdo.inc.php`, covering all PDO drivers centrally.

## Technical Analysis of the Malicious Payload

### 1. Connection String Truncation via NUL Byte

PDO truncates the Data Source Name (DSN) string at the first NUL byte (`\x00`). When the attacker injects `%00` into the `db` parameter, the closing quote in the DSN is dropped. The `pdo_pgsql` driver then appends the `user=` and `password=` values supplied by the visitor, and libpq parses the resulting malformed string as connection option pairs rather than a quoted value.

### 2. OpenSSL Engine Loading via sslkey Option

Among libpq's connection options, `sslkey` specifies the path to a client SSL key file. When this value begins with `/`, OpenSSL 3.x (with engine support) interprets it as a shared library path and loads it via `dlopen()`. The library's constructor function (`__attribute__((constructor))`) executes immediately upon loading.

### 3. Payload Delivery via PHP Temporary File

PHP stores uploaded request bodies exceeding 16 KB in temporary files. The attacker uploads the malicious shared library as part of the same HTTP request and references it via `/proc/self/fd/<n>`. The file descriptor number is stable per deployment configuration:
- **fd 6** in the official Docker image
- **fd 5** under php-fpm
- **fd 11** under Apache mod_php

### 4. Exploitation Preconditions

All of the following must hold:
- `pdo_pgsql` PHP extension is loaded (included in both official 6.x Docker builds)
- The web server can make outbound connections to an attacker-controlled host
- The temporary directory is not mounted with `noexec`
- OpenSSL 3.x with engine support is available
- The password check is irrelevant (happens post-connection)

### 5. Post-Exploitation Impact

Code executes as the web server account (not root). In the Docker image, this account owns the web directory, allowing an attacker to modify Adminer's source files and capture database credentials entered by legitimate users. No escape to the Docker host has been demonstrated.

## Indicators of Compromise (IOCs)

<!-- revision: removed vestigial defanging convention block; this vulnerability has no network-infrastructure IOCs (IPs/domains/URLs) requiring defanging -->

### Package / Software Level

| Package / Component | Vulnerable Version | Description |
|---------------------|-------------------|-------------|
| Adminer (vrana/adminer) | <= 6.3.3 | All versions through 6.3.3; PDO PostgreSQL NUL byte not sanitized |
| Docker: adminer:latest | 6.3.2 (as of 2026-12-26) | Official Docker Hub image still ships vulnerable version |
| Docker: adminer:6.3.3 | 6.3.3 | Affected; fix only in 6.3.4 |
| Docker: adminer:5.4.2 | 5.4.2 | 5.x line affected; no fixed 5.x release listed |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Linux/Docker | `/tmp/visitor-was-here` | N/A | PoC test artifact (not a general IOC; confirms execution) |
| Linux/Docker | Web directory (Adminer files) | Compare against known-good | Post-exploitation: attacker may modify Adminer to capture credentials |
| Linux | `/proc/self/fd/5`, `/proc/self/fd/6`, `/proc/self/fd/11` | N/A | PHP temp file FD references used in exploitation (config-dependent) |

### Network

| Type | Value | Context |
|------|-------|---------|
| HTTP Parameter | `%00` in `db` parameter | Exploit payload: NUL byte truncates PDO connection string |
| HTTP Parameter | `sslkey` in username field | Exploit payload: forces OpenSSL engine load |
| HTTP Parameter | `ext=pdo` | Precondition: selects vulnerable PDO code path |
| HTTP Parameter | `pgsql` in driver field | Precondition: selects PostgreSQL driver |
| Network Pattern | Outbound connection from web server to unexpected external host | Post-exploitation: may indicate attacker-controlled PostgreSQL server |

### Behavioral

- HTTP POST to Adminer login page containing `%00` (URL-encoded NUL byte) in the `db` form field, combined with `sslkey` in the `username` field and `ext=pdo` in the request
- Outbound TCP connections from the web server process to external hosts on PostgreSQL port (5432) or non-standard ports
- Unexpected file modifications in the Adminer web directory (credential harvesting backdoor)
- PHP temporary files containing ELF shared object headers (uploaded malicious libraries)

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Unauthenticated exploitation of Adminer login page via crafted POST request with NUL byte injection |
<!-- revision: replaced T1059 (Command and Scripting Interpreter) with T1129 (Shared Modules); execution occurs via dlopen() of a shared library, not a scripting interpreter -->
| T1129 | Shared Modules | Arbitrary code execution via shared library constructor loaded through OpenSSL engine mechanism (dlopen of attacker-supplied .so) |
| T1505.003 | Server Software Component: Web Shell | Post-exploitation modification of Adminer source files to capture database credentials |

## Impact Assessment

- **Breadth:** Any Adminer installation reachable from the network (versions <= 6.3.3). Docker Hub shows 100M+ pulls for the official image. The 5.x line is also affected with no fixed 5.x release.
- **Depth:** Full code execution as the web server user. In Docker, ownership of the web directory enables credential harvesting. Database credentials entered into a tampered Adminer instance would be captured.
- **Stealth:** The exploit is a single HTTP request; no authentication is required. The login-ip plugin does not prevent exploitation. The PoC leaves minimal traces beyond the payload's own actions.
- **Exploitation status:** Working PoC published in the advisory. No in-the-wild exploitation reported yet, but the low barrier (single unauthenticated HTTP request) makes exploitation likely.

## Detection & Remediation

### Immediate Detection

Check web server access logs for exploitation attempts:

```bash
# Search for NUL byte encoding in Adminer-related requests
grep -i '%00' /var/log/apache2/access.log /var/log/nginx/access.log 2>/dev/null | grep -i 'adminer\|sslkey'

# Search for PDO extension selection with PostgreSQL
grep -i 'ext=pdo.*pgsql\|pgsql.*ext=pdo' /var/log/apache2/access.log /var/log/nginx/access.log 2>/dev/null
```

Check Docker container version:

```bash
# Verify Adminer version inside running container
docker exec <container_name> cat /var/www/html/adminer.php | head -20 | grep -i version

# Check if running a vulnerable version
docker inspect adminer:latest | grep -i "6.3.2\|6.3.3"
```

Check for post-exploitation file tampering:

```bash
# Compare Adminer files against known-good copies
find /path/to/adminer -name "*.php" -newer /path/to/adminer/adminer.php -ls

# Check for unexpected files in Adminer directory
find /path/to/adminer -name "*.so" -o -name "*.php" -newer /path/to/adminer/index.php
```

### Remediation

1. **Update immediately:** Replace the deployed Adminer file with version 6.3.4 or later. Remove old copies that may be accessible under other filenames.
2. **Docker:** Do not rely on `docker pull adminer:latest` alone -- the `latest` tag still maps to 6.3.2. Check the version inside the running container and recreate with a known-good 6.3.4+ image when available.
3. **Rotate credentials:** If the login page was exposed, rotate all database credentials that were entered into Adminer. Compare deployed PHP files against known-good copies to detect tampering.
4. **Restrict access:** Place HTTP authentication (e.g., Basic auth via web server config) in front of Adminer as a defense-in-depth measure. The login-ip plugin does NOT prevent this vulnerability.

### Long-Term Hardening

- **Network segmentation:** Restrict Adminer access to trusted management networks only. Never expose directly to the internet.
- **WAF rules:** Block requests containing `%00` in query strings and POST bodies targeting database management tools.
- **Outbound filtering:** Restrict outbound connections from web servers to only required destinations (prevents the attacker-controlled PostgreSQL connection).
- **Filesystem protections:** Mount `/tmp` with `noexec` to prevent execution of uploaded shared libraries.
- **Container hardening:** Use read-only filesystems for web application containers where possible. Drop unnecessary capabilities.
- **Consider alternatives:** Evaluate whether Adminer is necessary in production environments. Its history of pre-auth vulnerabilities (MSSQL RCE July 2026, SSRF Sep 2026, CVE-2021-21311 in CISA KEV) suggests a pattern of auth-bypass risks.

## Detection Rules

These detections target the specific exploitation pattern of GHSA-ppcf-545x-q33p: the combination of a URL-encoded NUL byte (`%00`) with the `sslkey` PostgreSQL connection option in HTTP requests to Adminer. The Sigma rules key on web server / proxy log fields; the Snort and Suricata rules inspect HTTP POST bodies on the wire. Compiles does not equal fires -- verify in your pipeline with representative traffic.

### Sigma: Adminer Pre-Auth RCE Exploit - NUL Byte and SSLKey in Request

Detects HTTP requests containing both `%00` (NUL byte) and `sslkey`, the distinctive signature of GHSA-ppcf-545x-q33p exploitation. Requires a WAF or reverse proxy that logs POST body parameters (both indicators are in POST form fields, not the URL query string).
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check failed (env: proxy blocks MITRE ATT&CK data download, not a rule defect); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. No pipeline-mapped conversion (no proxy pipeline available). Values are real (not defanged): %00 and sslkey are literal content. FP risk negligible: legitimate requests never combine NUL bytes with sslkey. Evasion: double-encoding (%2500) or chunked transfer encoding would bypass. -->
<!-- revision: logsource changed from webserver to proxy, field from cs-uri-query to c-uri, confidence downgraded from high to medium; sslkey is in POST username field and %00 is in POST db field — standard web server access logs do not capture POST body parameters -->
```yaml
title: Adminer Pre-Auth RCE Exploit - NUL Byte and SSLKey in Request
id: 7c3e8a1f-d942-4b6e-a1c5-9f8d2e3b7a04
status: experimental
description: >
    Detects HTTP requests targeting Adminer that contain a URL-encoded NUL byte
    (%00) and sslkey in the request, indicative of pre-auth RCE exploitation via
    PDO PostgreSQL connection string truncation (GHSA-ppcf-545x-q33p). The NUL
    byte truncates the DSN and sslkey forces OpenSSL to load attacker-supplied
    code. Both indicators originate in POST form fields (db and username); this
    rule requires a WAF or reverse proxy that logs decoded POST body parameters.
references:
    - https://github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p
    - https://thehackernews.com/2026/12/adminer-fixes-critical-pre-auth-rce.html
author: Actioner
date: 2026-12-26
tags:
    - attack.t1190
logsource:
    category: proxy
detection:
    selection_nul:
        c-uri|contains: '%00'
    selection_sslkey:
        c-uri|contains: 'sslkey'
    condition: selection_nul and selection_sslkey
falsepositives:
    - Legitimate requests containing both %00 and sslkey are extremely unlikely
    - Requires a WAF or reverse proxy that logs POST body parameters in the URI or request fields
level: high
```

### Sigma: Adminer PDO PostgreSQL Driver Selection with NUL Byte

Detects the full exploit precondition chain: PDO extension selection (`ext=pdo`) combined with PostgreSQL driver and a NUL byte in the same request. Requires a WAF or reverse proxy that logs POST body parameters (the discriminating `%00` is in the POST body `db` field).
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma check failed (env: proxy blocks MITRE ATT&CK data download, not a rule defect); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. ext=pdo and pgsql may appear in URL query string but %00 (the discriminator) is in POST body db field. FP: ext=pdo with pgsql is legitimate; the %00 component is the discriminator. -->
<!-- revision: logsource changed from webserver to proxy, field from cs-uri-query to c-uri, confidence downgraded from high to medium; %00 in db parameter is a POST form field not captured by standard web server access logs -->
```yaml
title: Adminer PDO PostgreSQL Driver Selection with NUL Byte in Request
id: 2a5f9b3c-e817-4d0a-b6f2-1c4e8d7a9f35
status: experimental
description: >
    Detects HTTP requests to Adminer selecting the PDO extension (ext=pdo)
    combined with a PostgreSQL driver and a NUL byte (%00) in the request.
    This combination is a precondition for exploiting GHSA-ppcf-545x-q33p,
    which allows pre-auth RCE via PDO PostgreSQL connection string truncation.
    The ext=pdo and pgsql parameters may appear in the URL query string, but the
    discriminating NUL byte is in the POST body db field; this rule requires a
    WAF or reverse proxy that logs POST body parameters.
references:
    - https://github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p
    - https://thehackernews.com/2026/12/adminer-fixes-critical-pre-auth-rce.html
author: Actioner
date: 2026-12-26
tags:
    - attack.t1190
logsource:
    category: proxy
detection:
    selection_pdo:
        c-uri|contains: 'ext=pdo'
    selection_nul:
        c-uri|contains: '%00'
    selection_pgsql:
        c-uri|contains: 'pgsql'
    condition: selection_pdo and selection_nul and selection_pgsql
falsepositives:
    - Legitimate Adminer usage with PDO extension does not include NUL bytes
    - Requires a WAF or reverse proxy that logs POST body parameters in the URI or request fields
level: high
```

### Snort: Adminer Pre-Auth RCE Exploit via PDO PostgreSQL NUL Byte

Detects HTTP POST requests containing `%00`, `sslkey`, and `pgsql` in the request body, matching the on-wire exploit payload for GHSA-ppcf-545x-q33p.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -c /etc/snort/snort.conf -R test.rules -T exit 0 (Snort 2.9.20). Rule matches URL-encoded %00 in POST body (the form-urlencoded representation). The three content matches in http_client_body provide high specificity. FP: legitimate POST bodies containing all three strings simultaneously is not expected. Evasion: multipart/form-data encoding, raw NUL byte (|00|) instead of URL-encoded, or double-encoding would bypass. -->
```snort
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - Adminer Pre-Auth RCE Exploit via PDO PostgreSQL NUL Byte (GHSA-ppcf-545x-q33p)"; flow:established, to_server; http_method; content:"POST"; http_client_body; content:"%00", fast_pattern; content:"sslkey"; content:"pgsql"; classtype:web-application-attack; reference:url,github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p; metadata:author Actioner, created 2026-12-26; sid:2100001; rev:1;)
```

### Suricata: Adminer Pre-Auth RCE Exploit via PDO PostgreSQL NUL Byte

Detects HTTP POST requests containing `%00`, `sslkey`, and `pgsql` in the request body, matching the on-wire exploit payload for GHSA-ppcf-545x-q33p.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T -S adminer-preauth-rce-suricata.rules -l /tmp/actioner exit 0 (Suricata 7.0.3). Uses dot-notation sticky buffers (http.method, http.request_body). Same detection logic as Snort rule but with Suricata syntax. FP/evasion considerations identical to Snort rule above. -->
```suricata
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - Adminer Pre-Auth RCE Exploit via PDO PostgreSQL NUL Byte (GHSA-ppcf-545x-q33p)"; flow:established,to_server; http.method; content:"POST"; http.request_body; content:"%00"; fast_pattern; content:"sslkey"; content:"pgsql"; classtype:web-application-attack; reference:url,github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p; metadata:author Actioner, created_at 2026-12-26; sid:2200001; rev:1;)
```

### YARA: N/A

No file-level indicators suitable for YARA detection. The advisory does not provide malware samples, file hashes, or distinctive byte patterns. The exploit payload is a dynamically generated shared object whose content varies per attacker.

## Lessons Learned

1. **Pre-authentication attack surface is critical.** Adminer's pattern of connecting to user-specified servers before checking credentials has now produced four pre-auth vulnerabilities in 18 months (MSSQL RCE, Elasticsearch/ClickHouse SSRF, and this PostgreSQL RCE). Any code that processes attacker input before authentication is a high-risk area.

2. **Partial fixes create false confidence.** The 6.3.1 fix addressed the NUL byte issue in the `pgsql` driver but missed the PDO variant -- a classic "fix the symptom, not the class" pattern. The 6.3.4 fix correctly addresses the shared PDO code path, covering all drivers.

3. **Docker image lag creates exposure windows.** The official `latest` tag still pointing to 6.3.2 (vulnerable) a full day after the advisory means organizations relying on automated pulls remain exposed. Container image pipelines should verify specific fixed versions, not floating tags.

4. **Defense-in-depth matters for admin tools.** The login-ip plugin did not prevent exploitation. HTTP authentication at the web server layer, network segmentation, `noexec` on `/tmp`, and outbound connection filtering each independently reduce the attack surface.

## Sources

- [GHSA-ppcf-545x-q33p Advisory](https://github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p) -- primary advisory with full technical details, PoC, affected configurations, and fix
- [The Hacker News: Adminer Fixes Critical Pre-Auth RCE](https://thehackernews.com/2026/12/adminer-fixes-critical-pre-auth-rce.html) -- news coverage with timeline, Docker status, historical context, and remediation guidance
- [GHSA-g58q-jvwr-x3pg](https://github.com/vrana/adminer/security/advisories/GHSA-g58q-jvwr-x3pg) -- second advisory (MySQL/MariaDB SQL injection via database import) fixed in the same 6.3.4 release

---
*Report generated by Actioner*
