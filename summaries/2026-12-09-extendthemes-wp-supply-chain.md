# ExtendThemes WordPress Supply Chain Attack -- Rogue Admin Creation via Poisoned Notification Feeds

**Date:** 2026-12-09
**Author:** Actioner
**Confidence:** High
**Severity:** Critical

---

## Executive Summary

On December 6, 2026, a supply chain attack was discovered targeting eight WordPress plugins published by ExtendThemes, collectively installed on approximately 225,000 sites. Attackers compromised the vendor's remote promotional notification feeds, injecting malicious HTML that exploited a stored cross-site scripting (XSS) flaw caused by missing output escaping. When a WordPress administrator viewed the wp-admin dashboard, the poisoned notification executed JavaScript that loaded a remote payload from kiingxross[.]com. This payload created rogue administrator accounts and installed a fake plugin ("WP Object Cache Extension") containing a backdoor that wrote an encrypted must-use plugin for persistent access. Wordfence and WordPress.org responded by removing all eight plugins from the catalog, and a patched version of Kubio (2.9.5.1) was released. The vendor has not confirmed full remediation of the poisoned notification endpoints.

## Background

ExtendThemes (extendstudio.com) publishes WordPress themes and plugins including Kubio AI Page Builder, Colibri Page Builder, Mesmerize Companion, and several others. These plugins display promotional notifications fetched from remote JSON endpoints hosted on kubiobuilder[.]com and extendthemes[.]com. The notification content was rendered in the WordPress admin dashboard without proper output escaping, creating a stored XSS vector. Security researcher Theophile Bellintani reported the attack to Wordfence on December 6, 2026.

## Technical Analysis

### Stage 1: Notification Feed Poisoning

The attacker published poisoned notification records (IDs 88002 and 88003) to two API endpoints:

- `kubiobuilder[.]com/wp-json/wp/v2/notification`
- `extendthemes[.]com/wp-json/extendthemes/v1/notifications`

The notifications contained an unescaped HTML image tag with a deliberately invalid `src` attribute (causing a request to `/wp-admin/x` that returned 404) and an `onerror` event handler that loaded JavaScript from the attacker's server. The notification date fields were set to ensure immediate display.

### Stage 2: Malicious JavaScript Execution

The vulnerable code path in Kubio (`NotificationsManager.php`, line 286, version 2.9.5) used `wpautop()` with `echo` and no escaping. The plugins fetched notifications via `wp_remote_get()` and cached them with `set_transient()` for `DAY_IN_SECONDS` -- with no signature verification or field allowlist. The `isTimeToDisplay()` function returned true when `has_time_boundary` was false, ensuring the malicious notice displayed immediately.

The `onerror` handler loaded `loader.js` from `kiingxross[.]com/c-assets/` with a cache-busting query string. The script checked in with the C2, which could halt execution or select an attack chain.

**Affected Plugins and Versions:**

| Plugin | Vulnerable Version | Installs |
|---|---|---|
| Kubio AI Page Builder | <= 2.9.5 (confirmed exploited) | ~100,000+ |
| Colibri Page Builder | <= 1.0.392 | ~100,000+ |
| Mesmerize Companion | <= 1.6.179 | Thousands |
| One Page Express Companion | <= 1.6.55 | Thousands |
| Materialis Companion | <= 1.3.61 | Thousands |
| SiteLeads | <= 1.3.0 | Thousands |
| iConvert Email Marketer | <= 1.2.1 | Thousands |
| iConvert Promoter | <= 1.3.0 | Thousands |

**Note:** Colibri 1.0.305 used plain HTTP for its feed, further reducing the attack's barrier.

### Stage 3: Chain 1 -- Visible Rogue Admin Creation

The first attack chain:

1. Fetched `/wp-admin/user-new.php` to extract the `_wpnonce_create-user` nonce.
2. Read the logout link to discover the real login URL.
3. Created a visible administrator account with:
   - Random 6-9 character username
   - Random 16-character password
   - Free-mail email address (gmail.com, outlook.com, yahoo.com, or icloud.com)
4. Exfiltrated the credentials and login URL to the C2 server.

### Stage 4: Chain 2 -- Fake Plugin and Must-Use Backdoor

The second attack chain:

1. Navigated to `plugin-install.php?tab=upload` and `update.php?action=upload-plugin`.
2. Uploaded a fake plugin ZIP (served from C2) as "WP Object Cache Extension" version 1.1.3 by "CachePress Team" to `wp-content/plugins/wp-object-cache-ext/`.
3. Called `cache-rebuild.php` within the fake plugin, which:
   - Created a hidden administrator account using service-like names (e.g., `handler`, `support`) with email domains including wordpress.org, example.com, wp-mail.org, site-admin.net. The registration date was backdated 1-30 days before the oldest existing user.
   - Wrote an encrypted must-use plugin to `wp-content/mu-plugins/` with a legitimate-sounding name plus six hex characters. The code was encrypted with a per-site key and executed via `eval()`.
   - Stored hidden-account credentials in `wp_options` matching the pattern `_wp_%_hd`.
4. The hidden account was removed from user queries, the Wordfence admin list, and Users-screen counts.

### Stage 5: Persistent Access

The must-use plugin in `wp-content/mu-plugins/` provided persistent backdoor access. It used `gzinflate()` for decompression and `eval()` for execution, with per-site encryption making static signatures difficult. The must-use plugin loaded automatically on every WordPress page load without activation.

## Indicators of Compromise (IOCs)

### Network Indicators

| Type | Indicator | Context |
|---|---|---|
| Domain | kiingxross[.]com | C2 server serving loader.js |
| URL Path | /c-assets/loader.js | Malicious JavaScript loader path |
| API Endpoint | kubiobuilder[.]com/wp-json/wp/v2/notification | Poisoned notification feed |
| API Endpoint | extendthemes[.]com/wp-json/extendthemes/v1/notifications | Poisoned notification feed |
| Notification ID | 88002 | Malicious notification on kubiobuilder[.]com |
| Notification ID | 88003 | Malicious notification on extendthemes[.]com |

### Host Indicators

| Type | Indicator | Context |
|---|---|---|
| File Path | wp-content/plugins/wp-object-cache-ext/ | Fake plugin directory |
| File Path | wp-content/plugins/wp-object-cache-ext/cache-rebuild.php | Backdoor installer script |
| File Path | wp-content/mu-plugins/*[a-f0-9]{6}.php | Encrypted must-use backdoor |
| Plugin Header | "WP Object Cache Extension" 1.1.3 by "CachePress Team" | Fake plugin identity |
| WP Option | _wp_%_hd | Hidden admin credential storage |
| Transient | kubio_remote_notifications | Kubio's cached notification data |
| Transient | mesmerize_notifications | Legacy notification transient |
| HTTP Log | GET /wp-admin/x (404) | Broken image indicator from poisoned notification |
| HTTP Sequence | /wp-admin/x -> user-new.php -> plugin-install.php -> update.php -> cache-rebuild.php | Full attack chain in access logs |

### Rogue Account Patterns

- **Visible admin:** Random 6-9 char username, 16-char password, free-mail email (gmail.com, outlook.com, yahoo.com, icloud.com)
- **Hidden admin:** Service-like name (handler, support), email domains (wordpress.org, example.com, wp-mail.org, site-admin.net), registration date backdated before oldest existing user

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Supply Chain Compromise: Compromise Software Supply Chain | T1195.002 | Poisoning vendor notification feeds to deliver malicious payloads |
| Command and Scripting Interpreter: JavaScript | T1059.007 | Malicious JavaScript executed via onerror handler in admin dashboard |
| Create Account: Local Account | T1136.001 | Creation of rogue administrator accounts (both visible and hidden) |
| Server Software Component: Web Shell | T1505.003 | Fake plugin (cache-rebuild.php) and must-use backdoor plugin |
| Obfuscated Files or Information | T1027 | Per-site encrypted must-use plugin using gzinflate + eval |
| Hide Artifacts | T1564 | Hidden admin account removed from user queries and UI counts |
| Valid Accounts | T1078 | Use of created admin accounts for persistent access |

## Detection and Remediation

### Immediate Actions

1. **Audit administrator accounts:** Run `wp user list --role=administrator` and inspect `wp_usermeta` directly for hidden accounts removed from standard queries.
2. **Check for the fake plugin:** Look for `wp-content/plugins/wp-object-cache-ext/` directory.
3. **Inspect must-use plugins:** Check `wp-content/mu-plugins/` for unexpected files. Search for `gzinflate` patterns: `grep -Ril "gzinflate" wp-content/mu-plugins/`.
4. **Search for C2 references:** `grep -Ril "kiingxross" wp-content/`.
5. **Check wp_options:** Query for entries matching `_wp_%_hd` pattern.
6. **Review access logs:** Look for GET requests to `/wp-admin/x` returning 404, followed by requests to `user-new.php`, `plugin-install.php`, `update.php`, and `cache-rebuild.php`.
7. **Update Kubio** to version 2.9.5.1 or later; deactivate/remove all other affected plugins until patches are confirmed.
8. **Block the C2 domain** kiingxross[.]com at the network perimeter.

### Long-term Recommendations

- Monitor ExtendThemes notification endpoints for further compromise.
- Implement Content Security Policy (CSP) headers on WordPress admin pages to restrict external script loading.
- Use a web application firewall (WAF) to detect and block XSS payloads in admin dashboard contexts.
- Subscribe to Wordfence threat intelligence for ongoing updates on this campaign.

## Detection Rules

### Sigma Rules

<!-- revision: condition changed from OR to AND to require both /wp-admin/x 404 and user-new.php together; OR logic caused any user-new.php request to fire -->
**1. Rogue WordPress Admin Creation Sequence**
- File: `2026-12-09-extendthemes-wp-supply-chain-admin-creation.yml`
- ID: `d21fef52-2465-47c5-a5e7-4621be4609cd`
- Compile status: Compiles (Splunk + LogScale convert successful)
- Confidence: High
- Detects the /wp-admin/x broken-image 404 AND user-new.php access patterns together in web server logs, indicating the attack chain rather than normal admin activity.

<!-- revision: removed selection_plugin_upload as standalone match (any plugin upload would fire); kept only the highly-specific cache-rebuild.php path -->
**2. Fake WP Object Cache Extension Plugin Upload**
- File: `2026-12-09-extendthemes-wp-supply-chain-fake-plugin.yml`
- ID: `814137aa-73ab-4c9e-b96b-49616cb41ffa`
- Compile status: Compiles (Splunk + LogScale convert successful)
- Confidence: High (upgraded to Critical level)
- Detects HTTP requests to the attack-specific cache-rebuild.php path within the fake wp-object-cache-ext plugin directory.

**3. Kiingxross C2 Loader Script Request**
- File: `2026-12-09-extendthemes-wp-supply-chain-c2-loader.yml`
- ID: `c29f9544-0eb3-4ac3-baef-0cdf103203fe`
- Compile status: Compiles (Splunk + LogScale convert successful)
- Confidence: High
- Detects proxy/DNS requests to the kiingxross.com C2 domain.

<!-- revision: DROPPED Sigma rule "Poisoned Notification Feed Access" (notification-feed.yml / ID 8cd8844c) -- detects normal plugin behavior (legitimate endpoint accessed by all Kubio installations), not the attack -->

### YARA Rules

**1. ExtendThemes_Supply_Chain_Fake_Plugin**
- Compile status: Compiles (yarac clean)
- Confidence: High
- Detects the fake WP Object Cache Extension plugin artifacts on disk.

**2. ExtendThemes_Supply_Chain_MustUse_Backdoor**
- Compile status: Compiles (yarac clean)
- Confidence: Medium
- Detects the must-use backdoor plugin pattern (gzinflate + eval in mu-plugins context).

<!-- revision: removed standalone $c2_loader_path alternative -- /c-assets/ alone is too generic; now requires $c2_domain in all paths -->
**3. ExtendThemes_Supply_Chain_C2_Domain**
- Compile status: Compiles (yarac clean)
- Confidence: High
- Detects references to kiingxross.com C2 domain in files. The /c-assets/ path string is only matched when combined with the C2 domain to prevent false positives.

<!-- revision: second condition alternative now requires $kubio_notif specifically instead of allowing $loader_js -- bare notification IDs + loader.js is too broad -->
**4. ExtendThemes_Supply_Chain_Poisoned_Notification**
- Compile status: Compiles (yarac clean)
- Confidence: High
- Detects poisoned notification payloads with onerror XSS injection targeting ExtendThemes plugins. Notification ID matching now requires the kubio_remote_notifications transient key for specificity.

### Suricata Rules

**1. SID 2200001 - ExtendThemes Supply Chain C2 Domain kiingxross**
- Compile status: Compiles (suricata -T clean)
- Confidence: High
- Alerts on HTTP traffic to kiingxross.com.

**2. SID 2200002 - ExtendThemes Supply Chain Loader Script**
- Compile status: Compiles (suricata -T clean)
- Confidence: High
- Alerts on specific loader.js path on the C2 domain.

<!-- revision: DROPPED SID 2200003 (Poisoned Feed kubiobuilder) and SID 2200004 (Poisoned Feed extendthemes) -- these detect normal plugin behavior (legitimate endpoints accessed by all Kubio/ExtendThemes installations), not the attack itself -->

**3. SID 2200005 - ExtendThemes Fake Plugin cache-rebuild Access**
- Compile status: Compiles (suricata -T clean)
- Confidence: High
- Alerts on HTTP requests to cache-rebuild.php in the fake plugin path.

**4. SID 2200006 - ExtendThemes Broken Image Indicator wp-admin-x**
- Compile status: Compiles (suricata -T clean)
- Confidence: Medium
- Alerts on the characteristic /wp-admin/x request generated by the broken image in the poisoned notification.

## Sources

- [BleepingComputer - ExtendThemes Supply Chain Attack Creates Rogue WordPress Admins](https://www.bleepingcomputer.com/news/security/extendthemes-supply-chain-attack-creates-rogue-wordpress-admins/)
- [Wordfence - ExtendThemes Supply Chain Compromise](https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/)
- [Ostorlab - Kubio and ExtendThemes Plugins Compromised: Admin Takeover](https://blog.ostorlab.co/kubio-extendthemes-admin-takeover.html)
- [WordPress.org Changeset 3847805 (Kubio security fix)](http://plugins.trac.wordpress.org/changeset/3847805/kubio)
- [GBHackers - WordPress Supply Chain Attack](https://gbhackers.com/wordpress-supply-chain/)
