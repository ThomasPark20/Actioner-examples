# Drupal "Fail2Install" Pre-Authentication RCE — CVE-2026-132165 & CVE-2026-136716

**Date:** 2026-12-01
**Status:** FINAL
**TLP:** CLEAR
**Severity:** Critical (CVSS 9.8)

---

## Executive Summary

Two critical vulnerabilities in Drupal core's installer (`install.php`) — tracked as CVE-2026-132165 ("Fail2Install") and CVE-2026-136716 — allow unauthenticated remote code execution and site takeover against Drupal 8.9, 9, 10, and 11 installations. Both vulnerabilities are in the CISA Known Exploited Vulnerabilities (KEV) catalog with active exploitation confirmed since November 19, 2026. The attack chain exploits resource exhaustion to force Drupal's installer to reopen on a live production site, enabling an attacker to overwrite database configuration, create administrator accounts, and execute arbitrary PHP code. Approximately 55,800 internet-facing Drupal sites were exposed, with roughly 31,500 running vulnerable branches at the time of disclosure. Organizations running Drupal should patch immediately to versions 10.6.23, 11.3.23, or 11.4.14 and block access to `install.php`.

---

## Background: Drupal CMS

Drupal is an open-source content management system (CMS) written in PHP, widely deployed by governments, enterprises, and universities. It uses a web-based installer (`core/install.php`) for initial site setup, which writes database configuration to `sites/default/settings.php`. The installer determines whether a site is already installed by checking database connectivity and querying for expected tables. This design decision — using the database as the sole indicator of installation state — is the root cause of the Fail2Install vulnerability class.

---

## Technical Analysis

### CVE-2026-132165 — Fail2Install (SA-CORE-2026-017)

**Advisory Date:** 2026-11-18
**Drupal Severity:** Highly Critical (20/25)
**CWE:** CWE-306 (Missing Authentication for Critical Function)
**Discovery:** Anthropic OSS Scanner (ANT-2026-GMRPK0BU); independently by Kevin Gervot and Adam Kues (Searchlight Cyber)

#### Vulnerability Mechanism

The exploit chain has three stages, each targeting a different resource exhaustion primitive:

**Stage 1 — Database Connection Exhaustion:**
The attacker floods the Drupal site with requests to exhaust the database server's connection pool. PostgreSQL defaults to 97 usable connections; MySQL defaults to 151. The Drupal installer's first database check (`install_verify_database_settings()`) receives a "Too many connections" error (MySQL error 1040) and sets `database_verified` to FALSE — but critically does not halt the installer.

**Stage 2 — Race Condition ("FAIL, FAIL, SUCCESS"):**
A second database check attempts to query whether the site's tables exist. This also fails under connection pressure, leaving the "existing install" flag FALSE. However, a third check (`install_database_errors()`) may succeed if a connection becomes available, causing the installer to proceed with a fresh installation on a live, fully configured site.

**Stage 3 — Code Execution via SQLite + Apache RewriteRule Bypass:**
Once the installer is reopened, the attacker submits a SQLite database path ending in `.php` under the web root. The site name field is stored in this SQLite database, and by injecting PHP code as the site name, the attacker writes executable PHP into the `.php` file. Access to this file is obtained by exploiting an unanchored RewriteRule exception in Drupal's stock `.htaccess` that permits requests matching `/core/<name>.php` — a request path like `/modules/planted_file.php/core/install.php` passes this check, with Apache treating the suffix as `PATH_INFO`.

#### Per-Stack Exploitation Gadgets

| Stack | Gadget | Effect |
|---|---|---|
| Apache + PostgreSQL | CSS asset endpoint `include` parameter decompression | Amplified response holds connection open, stabilizes race |
| Apache + MySQL | `dblog` module + raw `0xFF` in `Referer` header | Triggers MySQL error 1366, forces two DB connections per request |
| PHP-FPM + PostgreSQL/MySQL | TCP source-port exhaustion via `/core/authorize.php` | POST with `X-HTTP-Method-Override: GET` produces fast 400 response after DB connect; ~575 req/s exhausts ephemeral ports |

#### Benchmarks (from Searchlight Cyber)

- On AWS `m7i.large` (4 vCPU): 575.5 req/s via `/core/authorize.php`, producing 250.7 TIME_WAIT sockets/s
- Remote exploitation reliable at 4+ vCPUs; 2 vCPU depends on deployment configuration
- Linux ephemeral port range (32768-60999) = 28,232 ports; TIME_WAIT holds for ~60s

### CVE-2026-136716 — Incomplete Fix Follow-Up (SA-CORE-2026-019)

**Advisory Date:** 2026-11-25
**Drupal Severity:** Highly Critical (21/25)
**CWE:** CWE-754 (Improper Checking for Unusual or Exceptional Conditions)

Sites in "unusual or incomplete install states" remained vulnerable after the CVE-2026-132165 fix. The vulnerable state is not visible in the admin UI, and already-compromised sites may no longer appear vulnerable. Sites that had their installer remotely accessible between November 18 and November 25 may have been compromised even after applying the first patch.

### Affected Versions

| Branch | CVE-2026-132165 Fixed | CVE-2026-136716 Fixed |
|---|---|---|
| Drupal 11.4.x | 11.4.13 | 11.4.14 |
| Drupal 11.3.x | 11.3.22 | 11.3.23 |
| Drupal 10.6.x | 10.6.22 | 10.6.23 |
| Drupal 11.0.x–11.2.x | No fix (EOL) | No fix (EOL) |
| Drupal 10.5.x and below | No fix (EOL) | No fix (EOL) |
| Drupal 8.9, 9 | Affected, no fix (EOL) | Affected, no fix (EOL) |
| Drupal 7, 8 pre-8.9 | Not affected | Not affected |

### Fix Details (Commit a15a19b)

1. Stops the installer when the configured database cannot be verified
2. Refuses to resume an installation that already has an `install_time` recorded
3. Binds in-progress installations to the browser session that started them
4. Stops the installer from changing `settings.php` permissions via `chmod`

---

## Indicators of Compromise

> **Note:** No network-level IOCs (IP addresses, domains, file hashes) have been published by researchers or in advisories. All indicators below are behavioral/artifact-based.

### Behavioral Indicators (Defanged where applicable)

| Type | Indicator | Context |
|---|---|---|
| HTTP Path | `/core/install.php` | Installer access on production site |
| HTTP Path | `/core/authorize.php` | Connection exhaustion endpoint (POST flood) |
| HTTP Header | `X-HTTP-Method-Override: GET` | Used with authorize.php POST flood |
| HTTP Path Pattern | `*.php/core/*.php` | Apache RewriteRule bypass via PATH_INFO |
| File Artifact | SQLite files with `.php` extension in web root | Planted web shell via installer |
| Config Change | `'driver' => 'sqlite'` in `settings.php` | Database configuration redirect |
| Database Error | `SQLSTATE[HY000] [1040] Too many connections` | MySQL connection exhaustion |
| Database Error | `FATAL: sorry, too many clients already` | PostgreSQL connection exhaustion |
| Database Error | `SQLSTATE[HY000] [2002] Cannot assign requested address` | TCP source-port exhaustion |
| Account Change | Unexpected modification of user 1 (uid=1) | Admin account takeover |
| File Change | Recent modification of `sites/default/settings.php` | Installer overwrote config |

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Exploit Public-Facing Application | T1190 | Exploitation of Drupal installer via unauthenticated HTTP requests |
| Command and Scripting Interpreter: Unix Shell | T1059.004 | PHP code execution via planted SQLite-PHP file (RewriteRule bypass stage) |
| Endpoint Denial of Service: OS Exhaustion Flood | T1499.001 | Database connection and TCP port exhaustion to trigger race condition |
| Stored Data Manipulation | T1565.001 | Modification of settings.php database configuration |
| Valid Accounts: Default Accounts | T1078.001 | Creation/takeover of Drupal user 1 (superadmin) |
| Server Software Component: Web Shell | T1505.003 | SQLite database file serving as PHP web shell |

---

## Detection & Remediation

### Immediate Actions

1. **Patch** to Drupal 10.6.23, 11.3.23, or 11.4.14 (addresses both CVEs)
2. **Run `update.php`** after patching — an update hook is required to fix existing production sites in vulnerable states
3. **Block installer access** at the web server level:
   - Apache (vhost config): `<Location "/core/install.php"> Require all denied </Location>`
   - Nginx: `location ^~ /core/install.php { return 404; }`
4. **Remove web server write access** to `sites/default/settings.php` and code directories (`modules/`, `themes/`)
5. **Verify user 1** email address is under your control; reset user 1 password
6. **Check logs** for requests to `install.php`, `authorize.php` POST floods, and database connection errors
7. **Rate-limit** connections per source at the WAF/network layer

### Post-Compromise Investigation

If the installer was remotely accessible after November 18, 2026:

- Review `settings.php` for unexpected changes (especially `'driver' => 'sqlite'`)
- Search for `.php` files with SQLite headers in the web root: files beginning with `SQLite format 3` but having a `.php` extension
- Check `install_time` state value for unexpected resets
- Audit all administrator accounts in `users_field_data`
- If compromised: restore from pre-attack backup, rotate database credentials and `hash_salt`, rebuild container images

---

## Detection Rules

**Rule count:** 12 alerting rules (4 Sigma, 3 Snort, 3 Suricata, 2 YARA). **Confidence spread:** 2 High, 10 Medium.

### Sigma Rules

<!-- audit: All 4 Sigma rules pass sigma check and convert successfully to Splunk (sigma convert --without-pipeline -t splunk) and LogScale/CrowdStrike (sigma convert --without-pipeline -t log_scale). Re-validated after revision pass 2026-12-01. -->

#### 1. Drupal Fail2Install — Installer Access on Production Site
Detects HTTP requests to Drupal's `/core/install.php`, which should not be accessible on production sites.
<!-- audit: file=rules/sigma/drupal-fail2install-installer-access.yml; sigma-check=pass; splunk-convert=pass; logscale-convert=pass; revised: tightened URI to /core/install.php, removed T1059.004 tag, lowered level to medium -->

| Property | Value |
|---|---|
| **File** | `rules/sigma/drupal-fail2install-installer-access.yml` |
| **Compile Status** | PASS (sigma convert to Splunk and LogScale) |
| **Confidence** | Medium — any install.php access triggers; legitimate installations will false-positive |
| **ATT&CK** | T1190 |

**Splunk:**
```spl
"cs-uri-stem"="*/core/install.php*" NOT ("cs-uri-stem" IN ("*.css*", "*.js*", "*.png*", "*.jpg*", "*.svg*"))
```

**LogScale (CrowdStrike):**
```
"cs-uri-stem"=/\/core\/install\.php/i not ("cs-uri-stem"=/\.css/i or "cs-uri-stem"=/\.js/i or "cs-uri-stem"=/\.png/i or "cs-uri-stem"=/\.jpg/i or "cs-uri-stem"=/\.svg/i)
```

#### 2. Drupal Fail2Install — authorize.php POST Request
Detects POST requests to `/core/authorize.php`, the endpoint used in CVE-2026-132165 exploitation for TCP source-port and database connection exhaustion. **Note:** the `X-HTTP-Method-Override` header used in the exploit is not visible in standard webserver access logs; network-level rules (Snort SID 2026002, Suricata SID 3026002) provide header-level detection.
<!-- audit: file=rules/sigma/drupal-fail2install-authorize-flood.yml; sigma-check=pass; splunk-convert=pass; logscale-convert=pass; revised: title/description corrected to reflect access-log limitation -->

| Property | Value |
|---|---|
| **File** | `rules/sigma/drupal-fail2install-authorize-flood.yml` |
| **Compile Status** | PASS (sigma convert to Splunk and LogScale) |
| **Confidence** | Medium — single POST is not necessarily malicious; volume/rate context needed. Header-level detection requires Snort/Suricata. |
| **ATT&CK** | T1190, T1499.001 |

**Splunk:**
```spl
"cs-uri-stem"="*/core/authorize.php" "cs-method"="POST"
```

**LogScale (CrowdStrike):**
```
"cs-uri-stem"=/\/core\/authorize\.php$/i "cs-method"=/^POST$/i
```

#### 3. Drupal Fail2Install — Apache RewriteRule Bypass via PATH_INFO
Detects HTTP requests containing `.php/core/` pattern indicating RewriteRule bypass for planted PHP file execution.
<!-- audit: file=rules/sigma/drupal-fail2install-rewriterule-bypass.yml; sigma-check=pass; splunk-convert=pass; logscale-convert=pass; unchanged -->

| Property | Value |
|---|---|
| **File** | `rules/sigma/drupal-fail2install-rewriterule-bypass.yml` |
| **Compile Status** | PASS (sigma convert to Splunk and LogScale) |
| **Confidence** | High — this path pattern is highly specific to the exploitation chain |
| **ATT&CK** | T1190, T1059.004 |

#### 4. Drupal Fail2Install — settings.php Modification
Detects file system modification of Drupal's `settings.php` by non-deployment processes. The filter excludes only CLI deployment tools (`composer`, `drush`); PHP processes (php-fpm, mod_php) are intentionally not filtered because the exploit operates through them.
<!-- audit: file=rules/sigma/drupal-fail2install-settingsphp-modification.yml; sigma-check=pass; splunk-convert=pass; logscale-convert=pass; revised: removed /php from filter (was suppressing actual attack), lowered level to medium -->

| Property | Value |
|---|---|
| **File** | `rules/sigma/drupal-fail2install-settingsphp-modification.yml` |
| **Compile Status** | PASS (sigma convert to Splunk and LogScale) |
| **Confidence** | Medium — requires file integrity monitoring; legitimate config changes may trigger |
| **ATT&CK** | T1190, T1565.001 |

**Splunk:**
```spl
TargetFilename="*/sites/default/settings.php" NOT (Image IN ("*/composer", "*/drush"))
```

**LogScale (CrowdStrike):**
```
TargetFilename=/\/sites\/default\/settings\.php$/i not (Image=/\/composer$/i or Image=/\/drush$/i)
```

### Hunt Queries

The following query was removed from alerting rules during review because it is too generic for specific altitude. Database connection errors occur in legitimate high-traffic scenarios and no artifact ties them to Fail2Install specifically. Use these as hunt queries when investigating potential Fail2Install activity alongside other indicators.

#### Database Connection Exhaustion Errors (formerly Sigma rule 5)

Search application/PHP logs for connection exhaustion strings that may indicate the resource-exhaustion stage of the attack:

**Splunk:**
```spl
(Message="*Too many connections*") OR (Message="*too many clients already*") OR (Message="*Cannot assign requested address*")
```

**LogScale (CrowdStrike):**
```
Message=/Too many connections/i or Message=/too many clients already/i or Message=/Cannot assign requested address/i
```

> **Why dropped from alerting:** Database connection errors (MySQL 1040, PostgreSQL max-clients, TCP EADDRNOTAVAIL) occur routinely under legitimate high-traffic conditions. Without correlation to other Fail2Install indicators (installer access, settings.php modification), this rule produces unacceptable false-positive rates. The original Sigma rule file is preserved at `/tmp/actioner/drupal-fail2install-db-exhaustion.yml` for reference.

### Snort Rules

<!-- audit: file=rules/snort/drupal-fail2install.rules; snort -T validation=PASS (Snort 2.9.20); 3 rules, sids 2026001-2026003; revised: SID 2026001 tightened to /core/install.php -->

Validated with Snort 2.9.20 (`snort -T` exit 0). Three rules covering installer access, authorize.php POST flood with method override header, and RewriteRule bypass pattern.

| SID | Title | Compile Status | Confidence |
|---|---|---|---|
| 2026001 | Drupal Fail2Install — install.php Access | PASS | Medium |
| 2026002 | Drupal Fail2Install — authorize.php POST Flood | PASS | Medium |
| 2026003 | Drupal Fail2Install — RewriteRule Bypass PATH_INFO | PASS | High |

**File:** `rules/snort/drupal-fail2install.rules`

### Suricata Rules

<!-- audit: file=rules/suricata/drupal-fail2install.rules; suricata -T validation=PASS (Suricata 7.0.3, exit 0); 3 rules, sids 3026001-3026003; revised: SID 3026001 tightened to /core/install.php -->

Validated with Suricata 7.0.3 (`suricata -T -S` exit 0). Three rules mirroring Snort coverage with Suricata-native `http.uri`, `http.method`, and `http.header` keywords.

| SID | Title | Compile Status | Confidence |
|---|---|---|---|
| 3026001 | Drupal Fail2Install — install.php Access | PASS | Medium |
| 3026002 | Drupal Fail2Install — authorize.php POST with Method Override | PASS | Medium |
| 3026003 | Drupal Fail2Install — RewriteRule Bypass PATH_INFO | PASS | High |

**File:** `rules/suricata/drupal-fail2install.rules`

### YARA Rules

<!-- audit: file=rules/yara/drupal-fail2install.yar; yarac compilation=PASS (exit 0); 2 rules; unchanged -->

Compiled successfully with `yarac` (exit 0). Two rules for file-level detection of exploitation artifacts.

| Rule | Title | Compile Status | Confidence |
|---|---|---|---|
| drupal_fail2install_sqlite_webshell | SQLite database with PHP extension and embedded PHP functions | PASS | High |
| drupal_fail2install_settings_tamper | Drupal settings.php modified to use SQLite driver | PASS | Medium |

**File:** `rules/yara/drupal-fail2install.yar`

---

## Sources

1. [The Hacker News — Drupal Fail2Install Exploit Details](https://thehackernews.com/2026/11/drupal-fail2install-exploit-details.html)
2. [The Hacker News — Drupal Warns of New Highly Critical Site Takeover Vulnerability](https://thehackernews.com/2026/11/drupal-warns-of-new-highly-critical.html)
3. [Drupal SA-CORE-2026-017 — CVE-2026-132165](https://www.drupal.org/sa-core-2026-017)
4. [Drupal SA-CORE-2026-019 — CVE-2026-136716](https://www.drupal.org/sa-core-2026-019)
5. [Searchlight Cyber — Fail2Install: System Limits Pre-Auth RCE in Drupal](https://www.slcyber.io/research/fail2install-system-limits-pre-auth-rce-drupal)
6. [StepSecurity — Fail2Install CVE-2026-132165 Analysis](https://www.stepsecurity.io/blog/fail2install-cve-2026-132165)
7. [CISA KEV Alert — Nov 24, 2026](https://www.cisa.gov/news-events/alerts/2026/11/24/cisa-adds-three-known-exploited-vulnerabilities-catalog)
8. [CISA KEV Alert — Nov 27, 2026 (CVE-2026-136716)](https://www.cisa.gov/news-events/alerts/2026/11/27/cisa-adds-three-known-exploited-vulnerabilities-catalog)
9. [CVE Record — CVE-2026-136716](https://www.cve.org/CVERecord?id=CVE-2026-136716)
10. [Drupal — Securing the Installer](https://www.drupal.org/docs/administering-a-drupal-site/security-in-drupal/securing-the-installer-installphp)
