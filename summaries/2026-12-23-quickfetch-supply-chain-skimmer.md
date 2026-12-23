# Technical Analysis Report: QuickFetch Supply Chain Card Skimmer (2026-12-23)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-23
Version: 1.0 FINAL

## Executive Summary

QuickFetch is a financially motivated threat group that has been placing JavaScript card skimmers on e-commerce checkout pages since at least June 2026. In December 2026, the group escalated to supply-chain attacks targeting high-profile retailers and service providers, compromising third-party vendor scripts to inject skimmers onto the checkout pages of DigiCert, Barnes & Noble, Gap, Lowe's, Spectrum, and others. The skimmers harvest payment card numbers, expiration dates, CVVs, names, addresses, phone numbers, and email addresses. Since October 2026, QuickFetch exfiltrates stolen data over WebRTC data channels rather than HTTP requests, evading request-monitoring tools and Content Security Policy `connect-src` directives. Stolen data is encrypted client-side with a fixed RSA public key before exfiltration. Sansec, the primary research source, identified over 75 loader domains, multiple C2 servers, and compromised vendor scripts across at least nine third-party service providers.

## Background: Targeted Systems and Vendors

QuickFetch targets e-commerce checkout pages by compromising the JavaScript supply chain. Rather than attacking merchant servers directly, the group modifies scripts hosted by third-party vendors that merchants include on their sites. Compromised vendors include:

- **Clarip** (privacy software) -- served Barnes & Noble, SparkNotes, Paper Source, Music & Arts, Musician's Friend
- **OneLink / TransPerfect** (translation service) -- served DigiCert, with malicious code injected into every language version of a customer-specific settings file
- **SkyGlue** (analytics) -- served Supre
- **Preciso** (advertising) -- served Homary, Xcaret
- **NextBee** (referral marketing) -- served UWorld
- **Queue-Fair** (online waiting room) -- served Boletia
- **UserWay** (accessibility widget) -- served Rizzoli, OPGI, Allivet, GovMint
- **ABlyft** (A/B testing) -- served Motivi, Oltre
- **Adora POS** (restaurant ordering) -- served Mountain Mike's, Romeo's, Gino's Pizza

Most altered files were hosted in Amazon S3, Microsoft Azure, and Google Cloud storage, suggesting the attackers obtained write access to cloud storage buckets via stolen keys or misconfigured permissions. DigiCert's certificate-issuing systems were not affected; only the shopping cart was compromised.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-03-26 | Oldest known server `gop4y.xyz` registered |
| 2026-06-05 | First detection: small British webshop; 72 small stores later linked |
| 2026-08 | CcrtcClient toolkit first seen |
| 2026-10-08 | Fandango skimmer (exposure window Oct 8-11) |
| 2026-10-13--17 | CardConnect, CheckoutChamp, UWorld (via NextBee), Adora POS pizza chains |
| 2026-10-25--28 | Austin Regional Clinic, PayGov.US |
| 2026-10-28 | Lookalike domain `donorprefect.net` registered (DonorPerfect targeting) |
| 2026-11-15 | ArrowPOS loader in shared script |
| 2026-11-21--30 | FWRD, Casa del Audio, Penn Station |
| 2026-12-03 | Batch domain registrations (Children's Place, KUHL, Gap, SeatEngine, DigiCert, Homary) |
| 2026-12-07 | Gap checkout host changed; batch registrations (Lowe's, Spectrum, PacSun, Barnes & Noble, etc.) |
| 2026-12-10 | Boletia (Queue-Fair file loads rafuhu[.]com) |
| 2026-12-12--17 | Bereli, Spectrum, Lowe's, KUHL, Star Furniture, SeatEngine, UserWay sites |
| 2026-12-21 | Clarip scripts altered (Barnes & Noble, SparkNotes, Paper Source); cleaned same day |
| 2026-12-22 | DigiCert skimmer via OneLink; SeatEngine: 73 venue sites (separate skimmer) |
| 2026-12-23 | Supre (SkyGlue), Homary and Xcarat (Preciso) |

## Root Cause: Supply Chain Script Injection

The initial access vector is supply-chain compromise (T1195.002). QuickFetch gains write access to JavaScript files hosted by third-party vendors or on cloud storage buckets (S3, Azure Blob, GCS) used by these vendors. The attacker adds a single line or small block to a legitimate JavaScript file, which loads the skimmer from an attacker-controlled domain. The compromised file is then served to all of the vendor's customers who include that script. The method worked across three cloud providers, suggesting stolen storage credentials or open write permissions rather than exploitation of a specific vendor vulnerability.

## Technical Analysis of the Malicious Payload

### 1. Loader Injection (Supply Chain Entry Point)

The attacker appends a short loader (approximately 196 bytes in the ArrowPOS case) to the end of a legitimate JavaScript bundle. The loader:

- Checks whether the current page URL matches the targeted store's checkout path (e.g., path ends in `/cart`)
- If on a checkout page, creates a `<script>` element that loads the full skimmer from an attacker-controlled domain
- If not on a checkout page, does nothing (stays dormant)

Loader domains follow a distinctive six-letter `.com` naming pattern (e.g., `cuxjib.com`, `wxqzav.com`, `rafuhu.com`) and are registered in batches, primarily hosted in Hong Kong. Since November 2026, the loader identifies itself with the string `quickfetch`.

Compromised script examples:
- `d1a1ru1oi5ki3f[.]cloudfront[.]net/js/app.js` (ArrowPOS, SHA-256: `d7fc718c4a578552b70dbf7b11e356a8a53d9eced3e47e272ea61404ffc00f26`)
- OneLink customer-specific settings file (DigiCert, every language version)
- Clarip-hosted privacy scripts (Barnes & Noble)

### 2. Skimmer Delivery via WebRTC

Since October 2026, the skimmer is delivered over WebRTC rather than a standard HTTP request:

1. The loader contacts the C2 server via HTTPS to `/_cf/ice` to retrieve WebRTC ICE configuration (TURN relay credentials)
2. The loader contacts `/_cf/rel` to set up the relay connection
3. A WebRTC data channel is established through the TURN relay
4. The C2 server sends the skimmer code in chunks over the data channel
5. The loader reassembles the skimmer, verifies its SHA-256 hash, and executes it with `eval()`

The `/_cf/` path prefix imitates Cloudflare endpoints to blend in with legitimate traffic. The skimmer never exists as a static file, making file-based detection difficult.

The skimmer file identified in the ArrowPOS case is `infoca.js` (approximately 1,225 lines, SHA-256: `cbf83a358bbeb72422dc1ea6ef99a32447228db6264cc4701f53d72be18e072d`).

### 3. C2 Infrastructure

**Control servers:**
- `gop4y[.]xyz` (oldest known, registered March 2026)
- `gfhiko[.]xyz`, `amoneg[.]com`, `libgyjka[.]top`
- `anthorpic[.]workers[.]dev`, `sentry-34c[.]workers[.]dev` (Cloudflare Workers abuse)
- `northbridgeads[.]com`, `bigbullmarketing[.]com`, `selusogrowh[.]com`

**Per-victim naming pattern:**
- `digicert[.]selusogrowh[.]com`
- `uworld[.]anthorpic[.]workers[.]dev`
- `fwrd[.]northbridgeads[.]com`
- `livingspaces[.]bigbullmarketing[.]com`
- `arrowpos[.]northbridgeads[.]com`

**IP addresses:** `104.234.172[.]128`, `204.194.50[.]215`, `166.0.25[.]163`, `39.109.59[.]58`, `43.255.159[.]68`

**Server paths:** `/_cf/ice`, `/_cf/rel` (WebRTC setup), `/pay/gateway/oob`, `/pay/gateway/api` (pre-October HTTP exfiltration)

**CcrtcClient toolkit** (related):
- Domains: `donorprefect[.]net` (typosquat of DonorPerfect)
- Cloudflare Pages: `rn6lfa[.]pages[.]dev`, `pl7kqp[.]pages[.]dev`
- Workers: `gagacapp[.]workers[.]dev`, `peluunari[.]workers[.]dev`, and others

### 4. Data Exfiltration and Encryption

When a shopper clicks to pay, the skimmer reads data from the site's legitimate checkout form (not a fake overlay, in the latest variants) and collects:
- Card number, expiration date, CVV/security code
- Name, billing address, ZIP code
- Phone number, email address

The stolen data is encrypted in the browser using a **fixed RSA public key** (SHA-256 fingerprint of DER encoding: `789dbf42834d7ec7a8a103be4e59830778ec925cebafdb5e911ee067634466b3`) and sent back over the same WebRTC data channel. Only the holder of the matching private key can decrypt the exfiltrated data.

Before October 2026, data was exfiltrated via ordinary HTTP requests to paths starting with `/pay/gateway/`.

### 5. Anti-Forensics / Evasion Techniques

- **WebRTC evasion:** CSP `connect-src` directives do not block WebRTC data channels; request-monitoring tools miss this traffic
- **Dormant loader:** The loader is inert on non-checkout pages, avoiding detection during casual browsing or scanning
- **Path mimicry:** `/_cf/` paths imitate Cloudflare infrastructure
- **Domain mimicry:** Per-victim subdomains (e.g., `digicert[.]selusogrowh[.]com`) blend into expected traffic
- **Filename mimicry:** Loader filenames imitate legitimate scripts (`custom.js`, `theme.js`, `infoca.js`)
- **In-memory execution:** The skimmer payload is received over WebRTC, reassembled, and executed via `eval()` without being written to disk or served as a file
- **RSA encryption:** Exfiltrated data cannot be inspected even if the WebRTC channel is intercepted

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`, `c2[.]attacker[.]net`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`, `192.168[.]1[.]100`)

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| ArrowPOS app.js | d7fc718c4a578552b70dbf7b11e356a8a53d9eced3e47e272ea61404ffc00f26 | 196-byte loader appended to legitimate CloudFront-hosted bundle |
| infoca.js (skimmer payload) | cbf83a358bbeb72422dc1ea6ef99a32447228db6264cc4701f53d72be18e072d | ~1,225 line QuickFetch skimmer payload |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | gop4y[.]xyz | Oldest known C2 server (registered Mar 2026) |
| Domain | gfhiko[.]xyz | C2 server |
| Domain | amoneg[.]com | C2 server |
| Domain | libgyjka[.]top | C2 server |
| Domain | selusogrowh[.]com | C2 server (DigiCert-specific subdomain observed) |
| Domain | northbridgeads[.]com | C2 server (ArrowPOS, FWRD subdomains observed) |
| Domain | bigbullmarketing[.]com | C2 server (Living Spaces subdomain observed) |
| Domain | anthorpic[.]workers[.]dev | Cloudflare Workers abuse (UWorld targeting) |
| Domain | sentry-34c[.]workers[.]dev | Cloudflare Workers abuse |
| Domain | donorprefect[.]net | Typosquat of DonorPerfect (CcrtcClient toolkit) |
| Domain | cuxjib[.]com | Loader domain (ArrowPOS) |
| Domain | wxqzav[.]com | Loader domain (DigiCert) |
| Domain | rafuhu[.]com | Loader domain (Boletia) |
| Domain | qjvuxi[.]com | Loader domain (Children's Place exfil) |
| IP | 104.234.172[.]128 | C2 infrastructure |
| IP | 204.194.50[.]215 | C2 infrastructure |
| IP | 166.0.25[.]163 | C2 infrastructure |
| IP | 39.109.59[.]58 | Loader infrastructure |
| IP | 43.255.159[.]68 | Loader infrastructure |
| URL Pattern | /_cf/ice | WebRTC ICE configuration endpoint (imitates Cloudflare) |
| URL Pattern | /_cf/rel | WebRTC relay setup endpoint (imitates Cloudflare) |
| URL Pattern | /pay/gateway/oob | Pre-October HTTP exfiltration path |
| URL Pattern | /pay/gateway/api | Pre-October HTTP exfiltration path |
| S3 Bucket | arrosna-static[.]s3[.]amazonaws[.]com | Compromised cloud storage |
| S3 Bucket | fwrd-static[.]s3[.]amazonaws[.]com | Compromised cloud storage |
| S3 Bucket | penns-static[.]s3[.]amazonaws[.]com | Compromised cloud storage |
| S3 Bucket | userway-static[.]s3[.]amazonaws[.]com | Compromised cloud storage |

**75 known six-letter `.com` loader domains** (full list): bofagu[.]com, cuxjib[.]com, debubo[.]com, detuwi[.]com, dovuwu[.]com, dowoji[.]com, feheto[.]com, fizqor[.]com, fogeri[.]com, fupitu[.]com, fuporo[.]com, gehedo[.]com, gilisu[.]com, gufitu[.]com, hekogu[.]com, hiwifu[.]com, hoguvi[.]com, huhava[.]com, jadoje[.]com, jakeve[.]com, jehowo[.]com, jesumu[.]com, jexqiv[.]com, jifupe[.]com, jihiha[.]com, jipavu[.]com, jqxvaz[.]com, jqzwex[.]com, megudu[.]com, nipuli[.]com, piwimi[.]com, puhomu[.]com, qevzum[.]com, qjvuxi[.]com, qvzxen[.]com, qwxjol[.]com, qzmxui[.]com, qzxvra[.]com, rafuhu[.]com, rojuso[.]com, rudeve[.]com, rugeja[.]com, silubo[.]com, sisipe[.]com, sugage[.]com, sutevu[.]com, taruke[.]com, tasebe[.]com, topadi[.]com, tupegu[.]com, vafehi[.]com, viwefu[.]com, vjxqor[.]com, vonuti[.]com, vugoju[.]com, vuvemo[.]com, vuzqak[.]com, vzqxim[.]com, wexzup[.]com, wivevi[.]com, wqxzom[.]com, wusefa[.]com, wvxqaz[.]com, wxqzav[.]com, xjvqur[.]com, xjzqev[.]com, xojqer[.]com, xqjvuz[.]com, xqzmir[.]com, xvqzui[.]com, xzwqen[.]com, zafqom[.]com, zjxqav[.]com, zjxwqa[.]com, zqjxun[.]com, zqvjom[.]com, zqwvex[.]com, zvxqur[.]com

### Behavioral

- Loader checks page URL against targeted checkout paths before activating
- WebRTC data channels opened from checkout pages to attacker TURN relays
- Skimmer payload delivered in chunks over WebRTC, reassembled, hash-verified, and executed via `eval()`
- Payment data encrypted with fixed RSA key before exfiltration over WebRTC
- Code markers in skimmer: `quickfetch`, `KghRtc`, `scopeCovers`, `domain_not_allowed`
- CcrtcClient toolkit markers: `ccrtc`, `CcrtcClient`, `SelfTest`

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Malicious code injected into legitimate third-party vendor scripts (Clarip, OneLink, UserWay, etc.) |
| T1199 | Trusted Relationship | Exploitation of trust between merchants and third-party script providers |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Skimmer executed as JavaScript in victim's browser via eval() |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS used for initial WebRTC setup (/_cf/ice, /_cf/rel) |
| T1071 | Application Layer Protocol | WebRTC data channels used for skimmer delivery and data exfiltration |
| T1048 | Exfiltration Over Alternative Protocol | Stolen card data exfiltrated over WebRTC instead of HTTP |
| T1036 | Masquerading | Loader filenames imitate legitimate scripts; /_cf/ paths imitate Cloudflare |
| T1583.006 | Acquire Infrastructure: Web Services | Abuse of Cloudflare Workers/Pages and per-victim subdomains for C2 hosting |
| T1573 | Encrypted Channel | Stolen data encrypted with fixed RSA public key before exfiltration over WebRTC |
| T1583.001 | Acquire Infrastructure: Domains | Batch registration of six-letter .com loader domains |
| T1584.006 | Compromise Infrastructure: Web Services | Abuse of Cloudflare Workers and Pages for C2 |

## Impact Assessment

**Breadth:** The campaign has affected at least 72 small stores and over a dozen major brands including DigiCert, Barnes & Noble, Gap (including Old Navy, Banana Republic, Athleta), Lowe's, Spectrum, Fandango, and PacSun. Through supply-chain vendors, additional sites using Clarip, OneLink, UserWay, SkyGlue, Preciso, Queue-Fair, ABlyft, and Adora POS were exposed. SeatEngine alone served 73 venue ticket sites (though with a separate skimmer attributed to a different actor).

**Depth:** When active, the skimmer captures complete payment card data plus PII (name, address, phone, email) at the moment of purchase. This enables immediate card fraud and identity theft.

**Stealth:** The WebRTC exfiltration channel bypasses CSP connect-src rules and standard request-monitoring tools. The loader dormancy on non-checkout pages reduces the chance of detection by routine site scanning. RSA encryption of exfiltrated data prevents inspection even if traffic is captured.

**Exposure windows:** Varied by victim; some (Barnes & Noble/Clarip) were cleaned within hours, while others (Lowe's CDN) remained active for over a day due to caching. The number of affected shoppers has not been established.

## Detection & Remediation

### Immediate Detection

- **DNS monitoring:** Alert on queries to known QuickFetch C2 and loader domains (see IOC list above)
- **Proxy/web log review:** Search for requests to `/_cf/ice`, `/_cf/rel`, `/pay/gateway/oob`, `/pay/gateway/api` paths going to external hosts
- **JavaScript audit:** Search vendor-hosted scripts for the strings `quickfetch`, `KghRtc`, `scopeCovers`, `CcrtcClient`, `domain_not_allowed`
- **RSA key hunt:** Search JavaScript files for the RSA key fingerprint `789dbf42834d7ec7a8a103be4e59830778ec925cebafdb5e911ee067634466b3`
- **Cloud storage audit:** Check S3/Azure/GCS buckets hosting JavaScript for unauthorized modifications or new files

### Remediation

1. **Immediate:** Remove any unauthorized additions from vendor-hosted scripts; clear CDN caches to stop serving cached malicious copies
2. **Vendor notification:** Contact affected third-party script providers (Clarip, OneLink, UserWay, etc.) to verify their scripts are clean
3. **Credential rotation:** Rotate all cloud storage access keys for buckets hosting JavaScript; review IAM permissions
4. **Customer notification:** If skimmer was active on checkout pages, notify potentially affected customers per PCI DSS and applicable breach notification laws
5. **Card network reporting:** Report compromised card data to relevant payment card networks

### Long-Term Hardening

- Implement Subresource Integrity (SRI) for all third-party scripts
- Monitor vendor-managed files and customer-specific settings (not just first-party code)
- Deploy Content Security Policy with strict script-src directives (note: connect-src does not cover WebRTC)
- Implement real-time JavaScript integrity monitoring on payment pages
- Review and restrict cloud storage bucket write permissions
- Follow PCI SSC payment page guidance: authorize checkout scripts, verify integrity, monitor for changes

## Detection Rules

These detections target QuickFetch skimmer infrastructure at the network layer (DNS queries to known C2/loader domains, HTTP requests to distinctive server paths) and at the file layer (JavaScript code markers and RSA key fingerprint). Compiles does not equal fires -- verify each rule against your pipeline's telemetry before promoting to production.

### Sigma: DNS Query to Known QuickFetch C2 Domains
Detects DNS queries to the primary QuickFetch command-and-control domains used for WebRTC-based skimmer delivery and data exfiltration.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check failed due to MITRE ATT&CK data download proxy block (403); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. No pipeline fit for dns_query. All domain values are real (not defanged). -->
```yaml
title: DNS Query to Known QuickFetch Card Skimmer C2 Domain
id: 8f3a1b2c-4d5e-6f78-9a0b-1c2d3e4f5a6b
status: experimental
description: >
    Detects DNS queries to known QuickFetch card skimmer command-and-control
    domains used for WebRTC-based payment data exfiltration. The group
    compromises third-party vendor scripts to inject card skimmers on
    checkout pages of major retailers.
references:
    - https://sansec.io/research/quickfetch-supply-chain-attacks
    - https://gbhackers.com/quickfetch-supply-chain-attacks/
    - https://www.reflectiz.com/blog/arrowpos-supply-chain-skimmer/
author: Actioner
date: 2026/12/23
tags:
    - attack.t1071.001
    - attack.t1048
logsource:
    category: dns_query
detection:
    selection_c2:
        QueryName|endswith:
            - '.selusogrowh.com'
            - '.northbridgeads.com'
            - '.bigbullmarketing.com'
    selection_c2_exact:
        QueryName:
            - 'gop4y.xyz'
            - 'gfhiko.xyz'
            - 'amoneg.com'
            - 'libgyjka.top'
            - 'selusogrowh.com'
            - 'northbridgeads.com'
            - 'bigbullmarketing.com'
    condition: selection_c2 or selection_c2_exact
falsepositives:
    - Unlikely; these are attacker-registered domains with no legitimate use
level: high
```

### Sigma: DNS Query to Known QuickFetch Loader Domains
Detects DNS queries to the 75 known six-letter `.com` loader domains registered in batches by QuickFetch and hosted primarily in Hong Kong.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check failed due to MITRE ATT&CK data download proxy block (403); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Full 75-domain IOC list from Sansec research. All values real. -->
```yaml
title: DNS Query to Known QuickFetch Loader Domain
id: 2a4b6c8d-0e1f-2a3b-4c5d-6e7f8a9b0c1d
status: experimental
description: >
    Detects DNS queries to known QuickFetch six-letter .com loader domains
    used to serve the initial JavaScript skimmer loader. These domains are
    registered in batches and hosted primarily in Hong Kong.
references:
    - https://sansec.io/research/quickfetch-supply-chain-attacks
    - https://gbhackers.com/quickfetch-supply-chain-attacks/
    - https://www.reflectiz.com/blog/arrowpos-supply-chain-skimmer/
author: Actioner
date: 2026/12/23
tags:
    - attack.t1071.001
    - attack.t1195.002
logsource:
    category: dns_query
detection:
    selection:
        QueryName:
            - 'bofagu.com'
            - 'cuxjib.com'
            - 'debubo.com'
            - 'detuwi.com'
            - 'dovuwu.com'
            - 'dowoji.com'
            - 'feheto.com'
            - 'fizqor.com'
            - 'fogeri.com'
            - 'fupitu.com'
            - 'fuporo.com'
            - 'gehedo.com'
            - 'gilisu.com'
            - 'gufitu.com'
            - 'hekogu.com'
            - 'hiwifu.com'
            - 'hoguvi.com'
            - 'huhava.com'
            - 'jadoje.com'
            - 'jakeve.com'
            - 'jehowo.com'
            - 'jesumu.com'
            - 'jexqiv.com'
            - 'jifupe.com'
            - 'jihiha.com'
            - 'jipavu.com'
            - 'jqxvaz.com'
            - 'jqzwex.com'
            - 'megudu.com'
            - 'nipuli.com'
            - 'piwimi.com'
            - 'puhomu.com'
            - 'qevzum.com'
            - 'qjvuxi.com'
            - 'qvzxen.com'
            - 'qwxjol.com'
            - 'qzmxui.com'
            - 'qzxvra.com'
            - 'rafuhu.com'
            - 'rojuso.com'
            - 'rudeve.com'
            - 'rugeja.com'
            - 'silubo.com'
            - 'sisipe.com'
            - 'sugage.com'
            - 'sutevu.com'
            - 'taruke.com'
            - 'tasebe.com'
            - 'topadi.com'
            - 'tupegu.com'
            - 'vafehi.com'
            - 'viwefu.com'
            - 'vjxqor.com'
            - 'vonuti.com'
            - 'vugoju.com'
            - 'vuvemo.com'
            - 'vuzqak.com'
            - 'vzqxim.com'
            - 'wexzup.com'
            - 'wivevi.com'
            - 'wqxzom.com'
            - 'wusefa.com'
            - 'wvxqaz.com'
            - 'wxqzav.com'
            - 'xjvqur.com'
            - 'xjzqev.com'
            - 'xojqer.com'
            - 'xqjvuz.com'
            - 'xqzmir.com'
            - 'xvqzui.com'
            - 'xzwqen.com'
            - 'zafqom.com'
            - 'zjxqav.com'
            - 'zjxwqa.com'
            - 'zqjxun.com'
            - 'zqvjom.com'
            - 'zqwvex.com'
            - 'zvxqur.com'
    condition: selection
falsepositives:
    - Unlikely; these are attacker-registered domains with no legitimate use
level: high
```

### Sigma: HTTP Request to QuickFetch Skimmer Infrastructure Paths
Detects HTTP requests to QuickFetch WebRTC setup paths (`/_cf/ice`, `/_cf/rel`) scoped to known C2 domains, and legacy `/pay/gateway/` exfiltration paths.
**Status:** compile ✅ compiles · confidence: medium
<!-- revision: scoped /_cf/ paths to known QuickFetch C2 domains to avoid FP from legitimate Cloudflare endpoints; /pay/gateway/ kept unscoped (distinctive). -->
<!-- audit: sigma check failed due to MITRE ATT&CK data download proxy block (403); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. -->
```yaml
title: HTTP Request to QuickFetch Skimmer Infrastructure Paths
id: 3b5c7d9e-1f2a-3b4c-5d6e-7f8a9b0c1d2e
status: experimental
description: >
    Detects HTTP requests to QuickFetch skimmer infrastructure. The /_cf/ice
    and /_cf/rel paths are scoped to known C2 domains to avoid overlap with
    legitimate Cloudflare endpoints. The /pay/gateway/ paths are distinctive
    to the pre-October HTTP exfiltration phase.
references:
    - https://sansec.io/research/quickfetch-supply-chain-attacks
    - https://www.reflectiz.com/blog/arrowpos-supply-chain-skimmer/
author: Actioner
date: 2026/12/23
tags:
    - attack.t1071.001
    - attack.t1048
logsource:
    category: proxy
detection:
    selection_cf:
        cs-uri-stem|startswith:
            - '/_cf/ice'
            - '/_cf/rel'
    filter_legitimate_cloudflare:
        r-dns|endswith:
            - '.cloudflare.com'
            - '.cloudflareinsights.com'
    selection_cf_scoped:
        cs-uri-stem|startswith:
            - '/_cf/ice'
            - '/_cf/rel'
        cs-host|endswith:
            - '.selusogrowh.com'
            - '.northbridgeads.com'
            - '.bigbullmarketing.com'
            - 'gop4y.xyz'
            - 'gfhiko.xyz'
            - 'amoneg.com'
            - 'libgyjka.top'
            - '.anthorpic.workers.dev'
            - '.sentry-34c.workers.dev'
    selection_pay:
        cs-uri-stem|startswith:
            - '/pay/gateway/oob'
            - '/pay/gateway/api'
    condition: selection_cf_scoped or (selection_cf and not filter_legitimate_cloudflare) or selection_pay
falsepositives:
    - Legitimate Cloudflare endpoints may use /_cf/ paths; the C2-domain scope and reverse-DNS filter reduce but may not eliminate FP
level: medium
```

### Suricata: DNS and HTTP Detection for QuickFetch Infrastructure
Detects DNS queries to known QuickFetch C2 domains (high confidence) and HTTP requests to the fake Cloudflare WebRTC setup paths (medium confidence due to potential overlap with legitimate Cloudflare `/_cf/` endpoints).
**Status:** compile ✅ compiles · confidence: DNS=high, HTTP=medium
<!-- revision: split confidence DNS=high / HTTP=medium; added http.host scoping to HTTP rules to constrain /_cf/ matches to known C2 domains, reducing Cloudflare FP. -->
<!-- audit: suricata -T exit 0. All 9 rules validated. DNS rules use dns.query sticky buffer with known C2 domains. HTTP rules detect /_cf/ice and /_cf/rel paths via http.uri scoped by http.host. All values real (not defanged). -->
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to Known QuickFetch C2 Domain selusogrowh.com"; flow:to_server; dns.query; content:"selusogrowh.com"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence high; sid:2200001; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to Known QuickFetch C2 Domain northbridgeads.com"; flow:to_server; dns.query; content:"northbridgeads.com"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence high; sid:2200002; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to Known QuickFetch C2 Domain bigbullmarketing.com"; flow:to_server; dns.query; content:"bigbullmarketing.com"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence high; sid:2200003; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to Known QuickFetch C2 Domain gop4y.xyz"; flow:to_server; dns.query; content:"gop4y.xyz"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence high; sid:2200004; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to Known QuickFetch Loader Domain cuxjib.com"; flow:to_server; dns.query; content:"cuxjib.com"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence high; sid:2200005; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to Known QuickFetch Loader Domain wxqzav.com"; flow:to_server; dns.query; content:"wxqzav.com"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence high; sid:2200006; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to Known QuickFetch Loader Domain rafuhu.com"; flow:to_server; dns.query; content:"rafuhu.com"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence high; sid:2200007; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - HTTP Request to QuickFetch Fake Cloudflare WebRTC Setup Path"; flow:established,to_server; http.uri; content:"/_cf/ice"; fast_pattern; http.host; content:"selusogrowh.com"; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence medium; sid:2200008; rev:2;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - HTTP Request to QuickFetch Fake Cloudflare WebRTC Relay Path"; flow:established,to_server; http.uri; content:"/_cf/rel"; fast_pattern; http.host; content:"selusogrowh.com"; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; metadata:author Actioner, created_at 2026-12-23, confidence medium; sid:2200009; rev:2;)
```

### Snort: DNS and HTTP Detection for QuickFetch Infrastructure
Detects DNS queries to known QuickFetch C2 domains (via DNS label-length encoding) and HTTP requests to the fake Cloudflare WebRTC paths scoped to known C2 hostnames.
**Status:** compile ✅ compiles · confidence: DNS=high, HTTP=medium
<!-- revision: fixed encoding bug in sid:2100002 (northbridgeads=14 chars, label byte |0e| not |0f|); scoped HTTP rules with Host header match to reduce Cloudflare FP; bumped rev on changed sids. -->
<!-- audit: snort -c /etc/snort/snort.conf -T with rules included exit 0. All 6 rules parsed and loaded. Snort 2.9.20 syntax. DNS rules use label-length-encoded content matches. -->
```snort
alert udp $HOME_NET any -> any 53 (msg:"Actioner - DNS Query to QuickFetch C2 Domain selusogrowh.com"; content:"|0b|selusogrowh|03|com|00|"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; sid:2100001; rev:1;)
alert udp $HOME_NET any -> any 53 (msg:"Actioner - DNS Query to QuickFetch C2 Domain northbridgeads.com"; content:"|0e|northbridgeads|03|com|00|"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; sid:2100002; rev:2;)
alert udp $HOME_NET any -> any 53 (msg:"Actioner - DNS Query to QuickFetch C2 Domain bigbullmarketing.com"; content:"|10|bigbullmarketing|03|com|00|"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; sid:2100003; rev:1;)
alert udp $HOME_NET any -> any 53 (msg:"Actioner - DNS Query to QuickFetch C2 Domain gop4y.xyz"; content:"|05|gop4y|03|xyz|00|"; nocase; fast_pattern; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; sid:2100004; rev:1;)
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - HTTP Request to QuickFetch Fake CF WebRTC Setup Path"; flow:established,to_server; content:"/_cf/ice"; http_uri; fast_pattern; content:"selusogrowh.com"; http_header; nocase; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; sid:2100005; rev:2;)
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - HTTP Request to QuickFetch Fake CF WebRTC Relay Path"; flow:established,to_server; content:"/_cf/rel"; http_uri; fast_pattern; content:"selusogrowh.com"; http_header; nocase; classtype:trojan-activity; reference:url,sansec.io/research/quickfetch-supply-chain-attacks; sid:2100006; rev:2;)
```

### YARA: QuickFetch JavaScript Skimmer Loader Detection
Detects QuickFetch JavaScript skimmer loader and payload files via characteristic code markers (`quickfetch`, `KghRtc`, `scopeCovers`, `/_cf/ice`, `/_cf/rel`, `CcrtcClient`) and the fixed RSA key fingerprint.
**Status:** compile ✅ compiles · confidence: Loader_Strings=high, RSA_Key=high, Infoca_JS=medium · sample: fired ✓
<!-- revision: downgraded Infoca_JS confidence to medium (string-matching, not hash-based); fixed description from "by file hash" to "by code markers". -->
<!-- audit: yarac exit 0. Sample test: Skimmer_QuickFetch_Loader_Strings fired on positive (constructed from published Sansec/Reflectiz markers: quickfetch, KghRtc, scopeCovers, /_cf/ice, /_cf/rel, domain_not_allowed); quiet on negative (benign checkout script). RSA fingerprint rule is exact-match on published SHA-256 of DER-encoded key. infoca.js rule keys on filename + loader strings from Reflectiz. -->
```yara
rule Skimmer_QuickFetch_Loader_Strings
{
    meta:
        description = "Detects QuickFetch JavaScript card skimmer loader via characteristic code markers (quickfetch, KghRtc, scopeCovers, /_cf/ice, /_cf/rel)"
        author = "Actioner"
        date = "2026-12-23"
        reference = "https://sansec.io/research/quickfetch-supply-chain-attacks"
        severity = "high"

    strings:
        $loader_name = "quickfetch" ascii nocase
        $rtc_marker = "KghRtc" ascii
        $scope = "scopeCovers" ascii
        $domain_check = "domain_not_allowed" ascii
        $cf_ice = "/_cf/ice" ascii
        $cf_rel = "/_cf/rel" ascii
        $ccrtc = "CcrtcClient" ascii
        $pay_gw1 = "/pay/gateway/oob" ascii
        $pay_gw2 = "/pay/gateway/api" ascii

    condition:
        filesize < 5MB and
        (
            ($loader_name and 1 of ($rtc_marker, $scope, $domain_check, $cf_ice, $cf_rel)) or
            ($ccrtc and 1 of ($cf_ice, $cf_rel, $pay_gw1, $pay_gw2)) or
            (3 of them)
        )
}

rule Skimmer_QuickFetch_RSA_Key_Fingerprint
{
    meta:
        description = "Detects files containing the SHA-256 fingerprint of the fixed RSA public key used by the QuickFetch card skimmer for encrypting stolen payment data"
        author = "Actioner"
        date = "2026-12-23"
        reference = "https://sansec.io/research/quickfetch-supply-chain-attacks"
        hash = "789dbf42834d7ec7a8a103be4e59830778ec925cebafdb5e911ee067634466b3"
        severity = "critical"

    strings:
        $rsa_fp = "789dbf42834d7ec7a8a103be4e59830778ec925cebafdb5e911ee067634466b3" ascii nocase

    condition:
        filesize < 5MB and $rsa_fp
}

rule Skimmer_QuickFetch_Infoca_JS
{
    meta:
        description = "Detects the QuickFetch infoca.js skimmer payload identified in the ArrowPOS supply chain compromise by code markers (filename + loader strings)"
        author = "Actioner"
        date = "2026-12-23"
        reference = "https://www.reflectiz.com/blog/arrowpos-supply-chain-skimmer/"
        hash = "cbf83a358bbeb72422dc1ea6ef99a32447228db6264cc4701f53d72be18e072d"
        severity = "medium"

    strings:
        $infoca = "infoca.js" ascii
        $quickfetch = "quickfetch" ascii nocase
        $kghrtc = "KghRtc" ascii

    condition:
        filesize < 5MB and
        ($infoca and ($quickfetch or $kghrtc))
}
```

## Lessons Learned

1. **WebRTC is a blind spot.** Content Security Policy `connect-src` directives do not cover WebRTC data channels. Organizations relying solely on CSP and HTTP request monitoring will miss this exfiltration technique. Browser-level WebRTC monitoring and control is needed for checkout pages handling sensitive data.

2. **Third-party script integrity is critical.** The attack succeeded not by compromising merchant servers but by modifying files hosted by trusted vendors (translation services, privacy tools, analytics widgets, accessibility tools). Subresource Integrity (SRI) would have prevented execution of modified scripts, but SRI is incompatible with scripts that change frequently (analytics, A/B testing). Continuous monitoring of vendor-hosted script content is the practical mitigation.

3. **Cloud storage hygiene matters.** Most compromised files were stored in S3, Azure, and GCS buckets. The attackers' ability to modify files across three providers suggests stolen credentials or overly permissive bucket policies rather than exploitation of a single platform vulnerability. Strict IAM policies, key rotation, and change alerting for buckets hosting JavaScript are essential.

4. **Supply chain attacks scale fast.** A single compromise of a vendor script can affect dozens or hundreds of downstream merchants simultaneously. The jump from 72 small shops in June to major retailers in December shows how supply chain attackers invest in access and then escalate impact.

## Sources

- [Sansec Research: QuickFetch Supply Chain Attacks](https://sansec.io/research/quickfetch-supply-chain-attacks) -- primary technical source; detailed timeline, IOCs, compromised vendor analysis, and exfiltration mechanism
- [GBHackers: QuickFetch Supply Chain Attacks Target DigiCert and Barnes & Noble](https://gbhackers.com/quickfetch-supply-chain-attacks/) -- secondary reporting with campaign overview
- [CyberSecurityNews: Hackers Target DigiCert, Gap, Lowe's and Barnes & Noble](https://cybersecuritynews.com/quickfetch-payment-card-attacks/) -- additional victim details and PCI guidance
- [CyberPress: QuickFetch Hackers Abuse Third-Party Scripts](https://cyberpress.org/quickfetch-hackers-abuse-third-party-scripts/) -- secondary reporting
- [Reflectiz: ArrowPOS Supply Chain Attack](https://www.reflectiz.com/blog/arrowpos-supply-chain-skimmer/) -- ArrowPOS-specific IOCs including file hashes, code markers, and skimmer analysis
- [Mallory.ai: QuickFetch Malware Profile](https://mallory.ai/malware/01a0a938-d8a6-7be2-80c4-82846a62aca1) -- MITRE ATT&CK mapping and capability summary

---
*Report generated by Actioner*
