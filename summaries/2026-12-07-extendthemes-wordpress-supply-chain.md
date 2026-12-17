# ExtendThemes WordPress Supply Chain Attack via Poisoned Notification Feeds

**Date:** 2026-12-07  
**Status:** FINAL  
**TLP:** CLEAR  
**Severity:** Critical  
**CVE:** None assigned  
**CVSS:** 5.4 (Wordfence, for the XSS entry point alone; operational severity is Critical due to full attack chain: supply chain compromise, admin takeover, web shell, and persistent backdoor)

---

## Executive Summary

On December 6, 2026, Wordfence disclosed an active supply chain compromise affecting eight WordPress plugins published by ExtendThemes. Attackers poisoned the remote promotional notification feeds consumed by these plugins rather than modifying the plugin source code on WordPress.org. The unescaped notice content executed JavaScript in the browsers of logged-in WordPress administrators, loading a malicious `loader.js` script from `kiingxross[.]com`. This payload created both a visible and a hidden rogue administrator account, installed a fake plugin for persistence, and exfiltrated credentials to an attacker-controlled server. The most impacted plugin is Kubio AI Page Builder with over 80,000 active installations. Combined with four legacy companion plugins, the total exposure is approximately 225,000 active installations. WordPress.org closed all eight plugins on the same day and committed a patch for Kubio (version 2.9.5.1). No CVE has been assigned as of reporting.

---

## Background

ExtendThemes is a WordPress plugin vendor behind Kubio AI Page Builder and several companion theme plugins. These plugins fetch promotional notices from remote feeds hosted at `kubiobuilder.com` and `extendthemes.com` and render them in the WordPress admin dashboard. The notice content was rendered without proper HTML escaping, creating a stored cross-site scripting (XSS) vector that could execute arbitrary JavaScript in the context of any logged-in administrator's browser session.

This is a supply chain attack in the truest sense: the attackers compromised the data feed, not the plugin distribution. Sites received malicious content through a trusted in-product update channel, making detection through traditional plugin code review impossible.

---

## Technical Analysis

### Phase 1: Feed Poisoning

The attackers injected malicious content into two notification feed endpoints:

- `kubiobuilder[.]com/wp-json/wp/v2/notification` (Notice ID: 88002)
- `extendthemes[.]com/wp-json/extendthemes/v1/notifications` (Notice ID: 88003)

The Kubio feed (88002) had no time limit or display delay, ensuring immediate execution. The ExtendThemes feed (88003) had dates set to 1970-01-01, which prevented display in some legacy plugins during testing. The method by which the attacker gained control of these feed endpoints has not been established.

### Phase 2: JavaScript Injection (XSS)

The poisoned notice embedded a broken image tag with an `onerror` handler:

The broken image (with `src="x"`) triggers a 404 for `/wp-admin/x`, then the `onerror` handler loads `loader.js` from `kiingxross[.]com`. Since the notice message field was rendered without escaping, the script executed in the authenticated admin's browser context with full WordPress admin privileges.

### Phase 3: C2 Check-In

The `loader.js` script contacts a command-and-control server before acting. The C2 responds with JSON flags that can:
- Stop the entire execution chain
- Skip one or both payload chains
- Skip sites that are already infected

This allows the attacker to selectively target sites and avoid re-infection.

### Phase 4: Rogue Administrator Creation (Chain 1)

The script uses the administrator's active session to create a **visible** rogue administrator account via `user-new.php`. Account characteristics:
- Usernames: 6-9 random lowercase letters
- Email domains: Gmail, Outlook, Yahoo, iCloud
- Service-style names: handler, support, backup
- Email domains also include: @wordpress.org, @example.com, @wp-mail.org, @site-admin.net

Credentials are exfiltrated to the attacker's server.

### Phase 5: Hidden Persistence (Chain 2)

The script uploads a fake plugin:
- **Name:** "WP Object Cache Extension"
- **Version:** 1.1.3
- **Claimed Author:** "CachePress Team"
- **Slug:** `wp-object-cache-ext`
- **Backdoor file:** `cache-rebuild.php`
- **Status:** Never activated (installed only)
- **ZIP timestamp:** 22:59 UTC, December 5, 2026

A **must-use plugin** (mu-plugin) is then installed in `/wp-content/mu-plugins/` with names that mimic core WordPress files:
- Example filenames: `class-wp-cache[6hex].php`, `wp-session-handler[6hex].php`
- Timestamps matched to `wp-config.php` to blend in

The mu-plugin hides the second rogue administrator account from the WordPress Users screen and from Wordfence, making it invisible through normal dashboard inspection.

### Stored Credentials Option

The attack stores credentials in `wp_options` with the key pattern: `_wp_[6hex]_hd`

### Cached Notice Transients

Poisoned notices are cached in WordPress transients:
- `kubio_remote_notifications`
- `mesmerize_notifications`
- `colibri-wp_notifications`
- Other theme-specific transient names

---

## Indicators of Compromise

### Malicious Domains

| Indicator | Type | Context |
|---|---|---|
| `kiingxross[.]com` | Domain | Hosts loader.js, C2 communication, credential exfiltration |
| `kiingxross[.]com/loader.js` | URL | Malicious JavaScript loader |

### Poisoned Feed Endpoints

| Indicator | Type | Context |
|---|---|---|
| `kubiobuilder[.]com/wp-json/wp/v2/notification` | URL | Poisoned Kubio notification feed (ID 88002) |
| `extendthemes[.]com/wp-json/extendthemes/v1/notifications` | URL | Poisoned ExtendThemes notification feed (ID 88003) |

### Filesystem Artifacts

| Indicator | Type | Context |
|---|---|---|
| `/wp-content/plugins/wp-object-cache-ext/` | Directory | Fake plugin directory |
| `/wp-content/plugins/wp-object-cache-ext/cache-rebuild.php` | File | Backdoor endpoint |
| `/wp-content/mu-plugins/class-wp-cache[6hex].php` | File | Hidden admin backdoor mu-plugin |
| `/wp-content/mu-plugins/wp-session-handler[6hex].php` | File | Hidden admin backdoor mu-plugin |

### Database Artifacts

| Indicator | Type | Context |
|---|---|---|
| `_wp_[a-f0-9]{6}_hd` | wp_options key | Stored exfiltrated credentials |
| `kubio_remote_notifications` containing "kiingxross" | Transient | Cached poisoned notification |
| `mesmerize_notifications` containing "kiingxross" | Transient | Cached poisoned notification |
| `colibri-wp_notifications` containing "kiingxross" | Transient | Cached poisoned notification |

### Web Server Log Indicators

| Indicator | Type | Context |
|---|---|---|
| 404 for `/wp-admin/x` | Access log | Broken image trigger from onerror handler |
| POST to `/wp-admin/user-new.php` following the 404 | Access log | Rogue admin creation |
| POST to plugin upload form | Access log | Fake plugin installation |
| Request to `cache-rebuild.php` | Access log | Backdoor access |

---

## Affected Plugins

| Plugin | Slug | Affected Versions | Fixed Version | Active Installs |
|---|---|---|---|---|
| Kubio AI Page Builder | kubio | <= 2.9.5 | 2.9.5.1 | 80,000+ |
| Colibri Page Builder | colibri-page-builder | <= 1.0.392 | None confirmed | Part of ~145,000 |
| Mesmerize Companion | mesmerize-companion | <= 1.6.179 | None confirmed | Part of ~145,000 |
| One Page Express Companion | one-page-express-companion | <= 1.6.55 | None confirmed | Part of ~145,000 |
| Materialis Companion | materialis-companion | <= 1.3.61 | None confirmed | Part of ~145,000 |
| SiteLeads | siteleads | <= 1.3.0 | None confirmed | Part of ~145,000 |
| iConvert Email Marketer | iconvert-email-marketer | <= 1.2.1 | None confirmed | Part of ~145,000 |
| iConvert Promoter | iconvert-promoter | <= 1.3.0 | None confirmed | Part of ~145,000 |

**Note:** Only Kubio had confirmed live exploitation in researcher testing. The four legacy plugins cached the malicious notices but did not display them in testing due to expired date parameters. However, all eight plugins share the same unescaped rendering vulnerability.

---

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Compromise Software Supply Chain | T1195.002 | Poisoned vendor notification feeds (not plugin code) |
| Command and Scripting Interpreter: JavaScript | T1059.007 | XSS payload executing JavaScript in admin browser via onerror handler |
| Create Account: Local Account | T1136.001 | Rogue visible and hidden WordPress admin accounts |
| Server Software Component: Web Shell | T1505.003 | cache-rebuild.php PHP web shell in fake plugin |
| Hide Artifacts | T1564 | Must-use plugin hides rogue admin from WordPress UI, Wordfence, and user queries |
| Exfiltration Over C2 Channel | T1041 | Credentials sent to kiingxross[.]com |

---

## Detection and Remediation

### Immediate Detection Steps

1. **Check administrator accounts directly in the database** (the hidden admin is not visible in wp-admin):
   ```sql
   SELECT u.ID, u.user_login, u.user_email, u.user_registered
   FROM wp_users u
   JOIN wp_usermeta m ON u.ID = m.user_id
   WHERE m.meta_key = 'wp_capabilities'
   AND m.meta_value LIKE '%administrator%';
   ```

2. **Search for the fake plugin:**
   ```bash
   ls -la /path/to/wordpress/wp-content/plugins/wp-object-cache-ext/
   ```

3. **Check must-use plugins directory:**
   ```bash
   ls -la /path/to/wordpress/wp-content/mu-plugins/
   ```

4. **Search wp_options for stored credentials:**
   ```sql
   SELECT * FROM wp_options WHERE option_name REGEXP '^_wp_[a-f0-9]{6}_hd$';
   ```

5. **Search for poisoned cached notices:**
   ```sql
   SELECT * FROM wp_options
   WHERE option_name LIKE '%notifications%'
   AND option_value LIKE '%kiingxross%';
   ```

6. **Check access logs for attack indicators:**
   ```bash
   grep '/wp-admin/x' access.log
   grep 'kiingxross' access.log
   ```

### Containment

1. **Block the notification feeds** via a WordPress mu-plugin filter on `pre_http_request` matching:
   - `/wp-json/wp/v2/notification`
   - `/wp-json/extendthemes/v1/notifications`
2. **Delete poisoned cached notice transients** (`kubio_remote_notifications`, `mesmerize_notifications`, `colibri-wp_notifications`)
3. **Deactivate affected plugins** if feed blocking cannot be confirmed

### If Compromised

1. Remove all unrecognized administrator accounts from `wp_users` and `wp_usermeta`
2. Delete `/wp-content/plugins/wp-object-cache-ext/` directory
3. Remove suspicious files from `/wp-content/mu-plugins/`
4. Delete the `_wp_[6hex]_hd` option from `wp_options`
5. Rotate all administrator passwords
6. Invalidate all active WordPress sessions
7. Regenerate salts and keys in `wp-config.php`
8. Update Kubio to 2.9.5.1 (if available) or remove the plugin entirely

---

## Detection Rules

### Sigma Rules

| Rule | File | Splunk | LogScale | Confidence |
|---|---|---|---|---|
| DNS Query for C2 Domain kiingxross.com | `2026-12-07-extendthemes-supply-chain-c2-dns.yml` | PASS | PASS | High |
| C2 Communication to kiingxross.com | `2026-12-07-extendthemes-supply-chain-c2-proxy.yml` | PASS | PASS | High |
| Webshell cache-rebuild.php Access | `2026-12-07-extendthemes-supply-chain-webshell.yml` | PASS | PASS | High |
| Suspicious Must-Use Plugin File Creation | `2026-12-07-extendthemes-supply-chain-mu-plugin-backdoor.yml` | PASS | PASS | Medium |

### Suricata Rules

| Rule | File | Suricata -T | Confidence |
|---|---|---|---|
| loader.js Request to kiingxross[.]com (SID 2026120701) | `2026-12-07-extendthemes-supply-chain.rules` | PASS | High |
| DNS Lookup for kiingxross[.]com (SID 2026120702) | `2026-12-07-extendthemes-supply-chain.rules` | PASS | High |

### YARA Rules

| Rule | File | yarac | Confidence |
|---|---|---|---|
| ExtendThemes_Supply_Chain_Loader_JS | `2026-12-07-extendthemes-supply-chain.yar` | PASS | High |
| ExtendThemes_Fake_Plugin_WP_Object_Cache_Ext | `2026-12-07-extendthemes-supply-chain.yar` | PASS | High |
| ExtendThemes_Poisoned_Notification_Cache | `2026-12-07-extendthemes-supply-chain.yar` | PASS | Medium |
| ExtendThemes_MU_Plugin_Backdoor | `2026-12-07-extendthemes-supply-chain.yar` | PASS | Medium |

**Note:** Notification feed request-URL rules (1 Sigma, 2 Suricata SIDs) were evaluated and dropped. The feed URLs are queried by all 225,000+ legitimate plugin installations, so matching on request URL alone would generate unacceptable false positive volume. Suricata 7.0.x cannot mix request-direction buffers (`http.host`) with response-direction buffers (`file_data`) in a single rule, precluding response-body inspection. The C2 domain rules (DNS + HTTP) provide comprehensive coverage of compromised sites. All Sigma rules were validated via `sigma convert --without-pipeline -t splunk` and `-t log_scale`. YARA rules were validated via `yarac`. Suricata rules were validated via `suricata -T`.

---

## Timeline

| Date (UTC) | Event |
|---|---|
| 2026-12-05 ~22:59 | ZIP file for fake wp-object-cache-ext plugin built (per timestamp) |
| 2026-12-06 ~09:13 | First confirmed compromise on a researcher's site (Kubio) |
| 2026-12-06 | Wordfence publishes PSA on ExtendThemes supply chain compromise |
| 2026-12-06 | WordPress.org Plugins Team closes all eight affected plugins |
| 2026-12-06 | Kubio 2.9.5.1 patch committed (availability limited) |
| 2026-12-07 | GBHackers publishes public report |

---

## Sources

- [Wordfence PSA: Supply Chain Compromise in ExtendThemes Ecosystem](https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/)
- [GBHackers: WordPress Supply Chain Attack](https://gbhackers.com/wordpress-supply-chain/)
- [Hol.org: ExtendThemes Kubio Supply Chain Compromise](https://hol.org/blog/extendthemes-kubio-supply-chain-compromise)
- [ZeroHour: Poisoned ExtendThemes feeds plant hidden WordPress administrator accounts](https://zerohour.day/item/6946347b1666125b9569dc30804d6566f0b842ab)
- [ZeroHour: Poisoned ExtendThemes feeds ran admin JavaScript in eight WordPress plugins](https://zerohour.day/story/00b8bb992643bf729222b63bcd2d9f29b1159b6c)
- [Mallory: Poisoned ExtendThemes Feeds Compromise WordPress Admins](https://mallory.ai/stories/01a24be8-7d46-791a-bc7a-e4e41a5f5fc4)
- [SecurityOnline: ExtendThemes Supply Chain Compromise Hits Kubio](https://securityonline.info/extendthemes-supply-chain-compromise-kubio/)
- [CyberPress: Popular WordPress Plugin Exploited](https://cyberpress.org/wordpress-plugin-exploit-uncovered/)
