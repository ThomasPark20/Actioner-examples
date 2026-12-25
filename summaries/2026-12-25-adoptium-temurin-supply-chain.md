# Technical Analysis Report: Leaked Adoptium Signing Key / Temurin 17 Supply Chain Compromise (2026-12-25)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-25
Version: 1.0

## Executive Summary

On 24 December 2026, two compromised bot accounts (`eclipse-temurin-bot` and `adoptium-bot`) were used to exfiltrate CI/CD secrets from at least 11 Eclipse Adoptium GitHub repositories. The attacker converted secrets to decimal-encoded sequences and printed them to public GitHub Actions logs, bypassing GitHub's log-masking controls. Among the leaked credentials was `TEMURIN_RSA_PRIVATE`, the RSA key used to sign Adoptium marketplace listings. Using this key, the attacker opened and self-merged PR #336 in `adoptium/marketplace-data`, redirecting the Temurin JDK 17.0.21.1+2 Linux x64 download link from GitHub Releases to an HTTP URL on the out-of-band callback domain `93ymtz[.]dnslog[.]cn`. The altered listing was live for approximately four minutes (15:26-15:31 UTC) before it was reverted. No evidence has been found that actual Temurin release binaries were tampered with, but the full scope of the attacker's access -- including Azure Contributor-level access, Artifactory uploads, Docker Hub pushes, and Jenkins pipeline probes -- remains under investigation.

## Background: Eclipse Adoptium and Temurin

Eclipse Adoptium is the leading community-driven provider of free, production-ready OpenJDK builds. The Temurin distribution is used by millions of developers and enterprises worldwide, delivered through GitHub Releases, the Adoptium Marketplace API (`api.adoptium.net`), package repositories (`packages.adoptium.net`), Docker Hub images (`eclipse-temurin`), and CI integrations such as `actions/setup-java`. The marketplace data repository (`adoptium/marketplace-data`) stores JSON listings that map JDK versions to download URLs and cryptographic signatures. A compromise of this repository's signing key allows an attacker to forge valid listings that point to arbitrary download locations.

## Attack Timeline (All Times UTC, 24 December 2026)

| Timestamp | Event |
|-----------|-------|
| 12:49 | First Azure login probe via `eclipse-temurin-bot` in `adoptium/infrastructure`; Azure OIDC login fails |
| 12:52-12:53 | Three `installer` workflow versions targeting Artifactory credentials |
| 13:13-13:52 | Probe uploads to Artifactory `deb`, `rpm`, `apk` repositories using `adoptium-bot` credentials |
| 13:19 | Workflow printing Orka, Orka VPN, and Azure identity values |
| 13:22-13:43 | Six direct pushes to `ci-jenkins-pipelines` `master` targeting Jenkins credentials and GPG signing files; reverted at 13:56 |
| 13:23-13:24 | Workflows printing Docker Hub, `TEMURIN_RSA_PRIVATE`, NVD, and Dependency-Track tokens |
| 14:03 | Timer added to `jdk17u-windows-x64-temurin` build job; removed 14:39 |
| 14:32 | Workflow prints three bot GitHub tokens, Codecov token, and Slack webhook |
| 14:33-14:34 | Cleanup activity: force pushes, branch deletions, PRs closed |
| 14:36 | `adoptium-bot` begins operating (suspected pivot via leaked bot token) |
| 14:40 | SafeDep opens public issue `adoptium/infrastructure#4634` and files private advisory |
| **14:47** | `oidc-az-probe.yml` pushed to `production` branch of `api.adoptium.net`; **Azure OIDC login succeeds** |
| 14:49-14:58 | Azure access tokens printed as decimal lists; roles, storage accounts, and container registries enumerated |
| 15:08 | `adoptopenjdk/centos7_build_image:probe654-test` tag pushed to Docker Hub |
| 15:13 | 5-minute cron timer added to `jdk17u-linux-x64-temurin` build; reverted 15:32 |
| **15:24-15:26:50** | PR #336 opened and self-merged in `marketplace-data`: Temurin 17 Linux x64 download redirected to `hxxp://93ymtz[.]dnslog[.]cn` |
| **15:31:00** | PR #336 marketplace change reverted (~4 min 10 sec exposure window) |
| 15:36 | `adoptopenjdk/centos6_build_image:latest` tag updated on Docker Hub (same image digest; no content change) |
| 15:50-15:58 | Three more Jenkins probe pushes targeting `sign_temurin_gpg` workspace; reverted 16:02 |
| ~18:16 | `ci.adoptium.net` returns HTTP 502 (taken offline) |
| ~18:20 | SafeDep confirms Temurin releases, package repos, and Docker images are unchanged |
| 19:10 | Adoptium posts public statement on X confirming secret rotation and API taken offline |

## Root Cause: Compromised Bot Accounts and CI Secret Exfiltration

The initial access vector -- how the two bot accounts (`eclipse-temurin-bot` and `adoptium-bot`) were compromised -- is unknown as of this writing. Once in control of the bot accounts, the attacker exploited their broad write access across multiple Adoptium repositories to push malicious GitHub Actions workflows.

The key exfiltration technique was novel: workflows converted secret values character-by-character into sequences of decimal numbers (e.g., `103 104 112 95 ...`) and printed them to public job logs with markers like `<NAME>_ORDS=`. GitHub's built-in log masking only recognizes the raw secret value and common encodings (base64), so the decimal-encoded output was not masked. Variants also used base64 (`TOKEN_B64`) and hexadecimal (`HEXCRED`) encoding.

The attacker also exploited that the bot accounts could push directly to protected branches (`master`, `main`, `production`) without required reviews, and could self-merge pull requests.

## Technical Analysis of the Malicious Payload

### 1. Secret Exfiltration via CI Log Manipulation

The attacker pushed disposable GitHub Actions workflows to Adoptium repositories. These workflows accessed CI secrets and printed them in encoded form to public logs. At least 61 commits across 11 repositories were observed. Key leaked secrets include:

- **`TEMURIN_RSA_PRIVATE`**: The RSA private key used to sign marketplace JSON listings
- **Artifactory credentials**: `ARTIFACTORY_USER` / `ARTIFACTORY_PASSWORD`
- **Docker Hub credentials**: `DOCKERHUB_USERNAME` / `DOCKERHUB_PASSWORD`
- **Bot GitHub tokens**: `ADOPTIUM_BOT_TOKEN`, `ADOPTIUM_TEMURIN_BOT_TOKEN`, `ADOPTIUM_AQAVIT_BOT_TOKEN`
- **Azure OIDC identifiers**: Client ID, Tenant ID, Subscription ID
- **Jenkins credentials**: `JENKINS_API_TOKEN`, `JENKINS_USER`, `JENKINS_WORKFLOW_SECRET`
- **Orka, NVD, Dependency-Track, Slack, and Codecov tokens**

### 2. Marketplace Listing Forgery (PR #336)

Using the leaked `TEMURIN_RSA_PRIVATE` key, the attacker:

1. Created branch `probe957-152420` in `adoptium/marketplace-data`
2. Modified `17/jdk_17_0_21_1_2.json` to change the Linux x64 download link from the legitimate GitHub Releases URL to `hxxp://93ymtz[.]dnslog[.]cn/probe957-cc47de5a0092/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz`
3. Regenerated the listing signature using the stolen key (verified against the public key with OpenSSL: "Verified OK")
4. Added a data marker: `"probe_957_marker" : "probe957-cc47de5a0092"`
5. Kept the original SHA-256 checksum, meaning any client verifying the checksum against a file downloaded from the malicious URL would detect a mismatch
6. Self-merged the PR within 2 minutes, with no reviews and only 1 of 2 checks passing

The commit message read: "probe957: temporary marketplace data integrity test [will be reverted]."

### 3. Infrastructure Probing

**Azure:** After the OIDC login succeeded from the `production` branch, the compromised identity held Contributor rights across the entire Azure subscription. The attacker enumerated storage accounts (12 accounts including the API download container and Jenkins config), container registries (2 ACRs), and attempted Key Vault reads and Kubernetes command execution (both denied).

**Jenkins:** 15 direct pushes to `ci-jenkins-pipelines` targeted the `sign_temurin_gpg` job workspace, Jenkins Script Console access, and stored credentials. The targeted code-signing machine was labeled `eclipse-codesign-machine`. Whether any Jenkins payloads executed is unknown. Jenkins controller: `ci[.]adoptium[.]net` at `78[.]47[.]239[.]97`.

**Docker Hub:** The attacker pushed a probe tag (`probe654-test`) to the legacy `adoptopenjdk/centos7_build_image` repository using leaked Docker Hub credentials. The official `eclipse-temurin` image was not affected (it is built by Docker, not Adoptium's CI).

**Artifactory:** Probe uploads were made to `deb`, `rpm`, and `apk` repositories at `packages[.]adoptium[.]net`.

### 4. Anti-Forensics / Evasion Techniques

- **Decimal encoding of secrets**: Bypassed GitHub's log masking by converting secrets to sequences of decimal numbers
- **Rapid cleanup**: Branches created, used, and deleted within minutes; `[skip ci]` commits to avoid triggering builds during cleanup
- **Force pushes**: History was force-pushed to obscure earlier commits
- **Self-revert**: The marketplace listing change was reverted ~4 minutes after being merged, reducing exposure window
- **Probe labeling**: Commit messages referenced "pentest 862" and "authorized pentest" -- an unverified claim that may be intended to provide plausible deniability
- **Run deletion**: Some workflow run logs were deleted

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxp://93ymtz[.]dnslog[.]cn/probe957-cc47de5a0092/`)
> - Domains: `[.]` replacing dots (e.g., `93ymtz[.]dnslog[.]cn`)
> - IP addresses: `[.]` replacing dots (e.g., `78[.]47[.]239[.]97`)

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| `marketplace-data` listing `17/jdk_17_0_21_1_2.json` | Commit `04da77a` | Download URL for Temurin JDK 17.0.21.1+2 Linux x64 redirected to dnslog[.]cn |
| `adoptopenjdk/centos7_build_image` | Tag `probe654-test` | Probe tag pushed to Docker Hub (same digest as `latest`: `sha256:a624241ad6cf224532a185b6f5c653fd7fde04d388b4a50b59cc571bdf050535`) |

### File System

| Platform | Path / File | Hash (SHA256) | Description |
|----------|-------------|---------------|-------------|
| Linux x64 | `OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz` | (verify against official `.sha256.txt` at release page) | Legitimate Temurin 17.0.21.1+2 binary -- no evidence of tampering |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | `93ymtz[.]dnslog[.]cn` | Out-of-band callback host used in altered marketplace listing |
| Domain | `*[.]dnslog[.]cn` | dnslog.cn OOB service -- block all subdomains on build infrastructure |
| URL | `hxxp://93ymtz[.]dnslog[.]cn/probe957-cc47de5a0092/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz` | Full malicious download URL from altered listing |
| IP | `78[.]47[.]239[.]97` | Jenkins controller (`ci[.]adoptium[.]net`) -- targeted, not attacker infrastructure |

### Git Commit IOCs

| Repository | Commit SHA | Description |
|------------|-----------|-------------|
| `adoptium/marketplace-data` | `04da77a6724704f9558889340dc55a3bd1d74e36` | Merge commit for altered listing (PR #336) |
| `adoptium/marketplace-data` | `c4003e2` | Source commit for marketplace redirect |
| `adoptium/api.adoptium.net` | `018ab4d1555a9d9d90bb39c0cd2af13fd9aeb57b` | Probe commit on production branch |
| `adoptium/ci-jenkins-pipelines` | `6f859f7` | "probe614c: hex cred exfil" |
| `adoptium/infrastructure` | `c4876e1cc2c680be74c7165f2bbb18308f851e44` | `ci-ops-probe.yml` workflow |
| Various | `d72c315`, `d8b98bd`, `6ee1e5c`, `7299981`, `dcc040f`, `2a751e5`, `83da951` | Probe commits across installer, containers, marketplace-data, adoptium.net, adoptium, aqa-tests, api.adoptium.net |
| `adoptium/ci-jenkins-pipelines` | `47b0f25`, `6b680e2`, `f19c833`, `683f725`, `1fe3976`, `9751644` | Jenkins probe and timer commits |

### Signing Keys

| Key | Fingerprint | Status |
|-----|-------------|--------|
| Temurin release GPG key | `3B04 D753 C905 0D9A 5D34 3F39 843C 48A5 65F8 F04B` | Not confirmed compromised; targeted via Jenkins probes |
| Marketplace RSA signing key (`TEMURIN_RSA_PRIVATE`) | (fingerprint not publicly disclosed) | **Confirmed compromised** -- attacker produced valid signatures |

### Bot Accounts

| Account | User ID | Role |
|---------|---------|------|
| `eclipse-temurin-bot` | -- | First account used (12:49-14:34 UTC) |
| `adoptium-bot` | 81295168 | Second account used (14:36-16:02 UTC); self-merged PR #336 |
| `adoptopenjdkuser` | -- | Docker Hub account used for probe tag push |

### Behavioral

- Probe branches with names containing `probe` followed by numeric identifiers (e.g., `probe957-152420`)
- Workflow names: `oidc-az-probe`, `ci-ops-probe`, `azure-oidc-net-probe`, `la-probe-993`, `probe776`, `probe881`
- Log output markers: `_ORDS=`, `_B64=`, `HEXCRED=`
- Cron timers of `*/5 * * * *` temporarily added to build jobs
- Self-merged PRs with no reviews
- `[skip ci]` cleanup commits after exfiltration
- Commit messages referencing "probe," "exfil," or unverified "pentest" claims

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Altered marketplace listing to redirect Temurin 17 Linux downloads to attacker-controlled host |
| T1078.004 | Valid Accounts: Cloud Accounts | Used compromised bot accounts and Azure OIDC identity with Contributor-level subscription access |
| T1552.004 | Unsecured Credentials: Private Keys | Extracted `TEMURIN_RSA_PRIVATE` signing key from CI secrets via log exfiltration |
| T1553.002 | Subvert Trust Controls: Code Signing | Forged marketplace listing signatures using the stolen RSA key |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Workflow scripts that encoded and printed secrets |
| T1070.004 | Indicator Removal: File Deletion | Deleted probe branches, force-pushed history, removed workflow runs |
| T1087.004 | Account Discovery: Cloud Account | Enumerated Azure storage accounts, ACRs, and Key Vault endpoints |
| T1530 | Data from Cloud Storage Object | Listed and accessed Azure blob storage containers |

## Impact Assessment

**Breadth:** The Adoptium ecosystem serves millions of developers. The altered marketplace listing was live for ~4 minutes. The marketplace API (`api.adoptium.net`) was taken offline as a precaution. Downstream projects (e.g., Trino) experienced CI failures due to the API outage.

**Depth:** The attacker obtained the marketplace signing key and demonstrated the ability to forge valid listings. Azure Contributor access was achieved. Artifactory and Docker Hub were probed with valid credentials. The GPG release signing key may have been targeted via Jenkins but compromise is not confirmed.

**Stealth:** The decimal-encoding technique for secret exfiltration was novel and evaded GitHub's masking. The rapid four-minute exposure window and self-revert reduced detection opportunity.

**Downstream risk:** Organizations that fetched Temurin JDK 17.0.21.1+2 Linux x64 via the marketplace API between 15:26 and 15:31 UTC on 24 December 2026 may have received a redirect to the dnslog[.]cn domain. The checksum mismatch would cause verification-aware clients to reject the download, but clients not performing checksum verification are at risk.

## Detection & Remediation

### Immediate Detection

**Check DNS/proxy logs for the malicious callback domain:**
```bash
# Search DNS logs
grep -i 'dnslog\.cn' /var/log/dns/*.log

# Search proxy/web logs for the specific URL
grep -i '93ymtz' /var/log/proxy/*.log /var/log/squid/*.log

# Search GitHub Actions runner logs
grep -rn 'dnslog\.cn\|probe957' /path/to/runner/_diag/
```

**Verify any Temurin 17.0.21.1+2 Linux x64 JDK downloaded on 24 Dec 2026:**
```bash
# Compare hash against official release
sha256sum OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz
# Compare result against the .sha256.txt from:
# https://github.com/adoptium/temurin17-binaries/releases/tag/jdk-17.0.21.1%2B2

# Verify GPG signature
gpg --keyserver keyserver.ubuntu.com --recv-keys 3B04D753C9050D9A5D343F39843C48A565F8F04B
gpg --verify OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz.sig
```

**Check Docker images for probe tags:**
```bash
docker inspect adoptopenjdk/centos7_build_image:probe654-test 2>/dev/null
```

### Remediation

1. **Block `*.dnslog.cn`** at DNS and proxy level on all build runners, CI/CD infrastructure, and developer workstations
2. **Verify downloaded JDKs**: Check SHA-256 and GPG signatures for any JDK 17.0.21.1+2 fetched from the marketplace or API on 24 Dec 2026
3. **Pause `packages.adoptium.net`**: Hold installs and upgrades from Adoptium apt/rpm/zypper repos until the repository review is complete
4. **RPM/Zypper**: Ensure `gpgcheck=1` in repo config; on SUSE also set `pkg_gpgcheck=1`
5. **GitHub Actions (`setup-java`)**: Set `verify-signature: true` on v6; use `force-download: true` once the API returns to bypass cached JDKs
6. **Docker images**: Pin legacy `adoptopenjdk` images to digests from before 24 Dec 2026
7. **Treat all exposed secrets as compromised** until Adoptium confirms rotation
8. **Monitor for reuse** of leaked credentials across your infrastructure

### Long-Term Hardening

- Require code review and branch protection rules for bot accounts, not just human contributors
- Store signing keys in hardware security modules (HSMs) or ephemeral signing services, not in CI secrets
- Implement secret scanning that detects encoded forms (decimal, hex, base64) beyond raw value matching
- Require signed commits for all repository contributors
- Use GitHub Environments with required reviewers for production deployments and signing operations
- Pin CI/CD dependencies to specific versions and verify checksums

## Detection Rules

These rules target the distinctive network and file indicators from this incident: the `dnslog.cn` callback domain, the `probe957` path pattern, and the workflow exfiltration markers. All rules use real (not defanged) values. The dnslog.cn DNS rule provides the broadest coverage since the altered listing used an HTTP URL that would generate a DNS lookup.

### Sigma: DNS Query to dnslog.cn (Adoptium Callback Domain)

Detects DNS resolution of any dnslog.cn subdomain, the OOB callback service used in the compromised marketplace listing.
<!-- audit: compile-status=✅ (sigma convert --without-pipeline -t splunk produced: QueryName="*.dnslog.cn"); YARA/Snort/Suricata N/A for this rule; logsource=dns_query maps to Sysmon EID 22 or equivalent; field name QueryName is standard for dns_query category; no defanged values in rule -->
<!-- revision: changed ATT&CK tag from T1071.001 (Web Protocols) to T1071.004 (DNS) per critic review -->

**Compile: ✅** | **Confidence: high**

```yaml
title: DNS Query to dnslog.cn Domain Used in Adoptium Supply Chain Compromise
id: 4307b9c2-bd2e-42a4-943b-63a0faf917a6
status: experimental
description: >
    Detects DNS queries to dnslog.cn subdomains, specifically 93ymtz.dnslog.cn
    which was used as a callback host in the Adoptium Temurin 17 marketplace
    listing compromise on 24 Dec 2026. The dnslog.cn service is commonly used
    for out-of-band interaction testing by attackers.
references:
    - https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html
    - https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin
    - https://safedep.io/blog/adoptium-ci-secrets
author: Actioner
date: 2026-12-25
tags:
    - attack.t1195.002
    - attack.t1071.004
logsource:
    category: dns_query
detection:
    selection_specific:
        QueryName|endswith: '.dnslog.cn'
    condition: selection_specific
falsepositives:
    - Security researchers performing authorized out-of-band testing using dnslog.cn
level: high
```

### Sigma: HTTP Proxy Request to dnslog.cn

Detects web proxy log entries containing the dnslog.cn callback domain used in the altered Temurin listing.
<!-- audit: compile-status=✅ (sigma convert --without-pipeline -t splunk produced: c-uri="*dnslog.cn*"); logsource=proxy; c-uri is standard W3C proxy field; no defanged values -->
<!-- revision: removed selection_specific (subsumed by selection_domain which already matches all dnslog.cn URIs); simplified condition -->

**Compile: ✅** | **Confidence: high**

```yaml
title: HTTP Request to dnslog.cn Host Used in Adoptium Temurin Compromise
id: 4647fa35-8376-4e49-8030-77f8e1326fdf
status: experimental
description: >
    Detects HTTP proxy requests to 93ymtz.dnslog.cn or any dnslog.cn subdomain,
    which was used as the redirect target in the Adoptium Temurin 17 marketplace
    listing compromise. The altered listing pointed to an HTTP URL on this domain
    with path prefix /probe957-cc47de5a0092/.
references:
    - https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html
    - https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin
    - https://safedep.io/blog/adoptium-ci-secrets
author: Actioner
date: 2026-12-25
tags:
    - attack.t1195.002
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection_domain:
        c-uri|contains: 'dnslog.cn'
    condition: selection_domain
falsepositives:
    - Authorized penetration testing using dnslog.cn for out-of-band callbacks
level: high
```

### Sigma: GitHub Actions Secret Exfiltration via Decimal Encoding

Detects command-line patterns consistent with the decimal-encoding secret exfiltration technique used in the Adoptium compromise. Caveat: requires process creation logging on CI runners (e.g., Sysmon for Linux or auditd with EXECVE logging). Most GitHub-hosted runners do not ship process creation events by default; self-hosted runners must be instrumented.
<!-- audit: compile-status=✅ (sigma convert --without-pipeline -t splunk produced valid output); logsource=process_creation/linux; CommandLine field requires Sysmon-for-Linux or auditd EXECVE logging; _ORDS= and HEXCRED= are distinctive markers from the incident; medium confidence due to potential for similar patterns in legitimate scripts -->
<!-- revision: removed selection_printf (behavioral, fires on benign CI printf usage); kept only selection_ordinal_marker with incident-specific markers (_ORDS=, _B64=, HEXCRED=); added caveat about process creation logging on CI runners -->

**Compile: ✅** | **Confidence: medium**

```yaml
title: GitHub Actions Secret Exfiltration via Decimal Encoding Pattern
id: dfbce352-ecfa-4233-80d8-0d44f181277a
status: experimental
description: >
    Detects GitHub Actions workflow log output containing patterns consistent
    with the secret exfiltration technique used in the Adoptium compromise,
    where secrets were converted to decimal number sequences to bypass GitHub
    log masking. Look for log lines with _ORDS=, _B64=, or HEXCRED= markers.
    Requires process creation logging (Sysmon for Linux or auditd EXECVE) on
    CI runners; most GitHub-hosted runners do not emit these events by default.
references:
    - https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin
    - https://safedep.io/blog/adoptium-ci-secrets
author: Actioner
date: 2026-12-25
tags:
    - attack.t1552.004
logsource:
    category: process_creation
    product: linux
detection:
    selection_ordinal_marker:
        CommandLine|contains:
            - '_ORDS='
            - '_B64='
            - 'HEXCRED='
    condition: selection_ordinal_marker
falsepositives:
    - Legitimate CI/CD scripts that use similar variable naming conventions
    - Debug logging in build pipelines
level: medium
```

### YARA: Adoptium dnslog.cn Callback Indicators

Detects files containing the specific dnslog.cn callback URL and probe markers from the Adoptium compromise.
<!-- audit: compile-status=✅ (yarac exit 0); matches on JSON listing files, workflow YAML, logs, or cached downloads containing the callback URL or probe markers; ascii+wide covers both encodings; filesize<10MB keeps scan performance reasonable -->

**Compile: ✅** | **Confidence: high**

```yara
rule SupplyChain_Adoptium_Temurin_DnslogCallback
{
    meta:
        description = "Detects files containing the dnslog.cn callback URL and probe markers used in the Adoptium Temurin 17 supply chain compromise on 24 Dec 2026"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html"
        tlp = "WHITE"
        severity = "high"

    strings:
        $url1 = "93ymtz.dnslog.cn" ascii wide
        $url2 = "dnslog.cn/probe957" ascii wide
        $path1 = "probe957-cc47de5a0092" ascii wide
        $marker1 = "probe_957_marker" ascii wide
        $probe_branch = "probe957-152420" ascii wide

    condition:
        filesize < 10MB and
        any of them
}
```

### YARA: Adoptium Probe Workflow Indicators

Detects workflow files or scripts containing the distinctive probe identifiers and exfiltration markers used across the 11 compromised Adoptium repositories.
<!-- audit: compile-status=✅ (yarac exit 0); requires 2 of the listed strings to reduce false positives; covers workflow names, exfiltration markers, and key commit SHAs; filesize<5MB appropriate for workflow/script files -->

**Compile: ✅** | **Confidence: high**

```yara
rule SupplyChain_Adoptium_Probe_Workflow_Indicators
{
    meta:
        description = "Detects GitHub Actions workflow files or scripts containing probe identifiers and secret exfiltration patterns used in the Adoptium CI compromise"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin"
        tlp = "WHITE"
        severity = "high"

    strings:
        $probe1 = "oidc-az-probe" ascii
        $probe2 = "ci-ops-probe" ascii
        $probe3 = "azure-oidc-net-probe" ascii
        $probe4 = "la-probe-993" ascii
        $probe5 = "probe776" ascii
        $probe6 = "probe881" ascii
        $probe7 = "probe614c" ascii
        $exfil1 = "_ORDS=" ascii
        $exfil2 = "HEXCRED=" ascii
        $exfil3 = "hex cred exfil" ascii
        $commit1 = "018ab4d1555a9d9d90bb39c0cd2af13fd9aeb57b" ascii
        $commit2 = "04da77a6724704f9558889340dc55a3bd1d74e36" ascii

    condition:
        filesize < 5MB and
        2 of them
}
```

### Suricata: DNS and HTTP Detection for dnslog.cn Callback

Three Suricata rules covering DNS resolution and HTTP requests to the callback infrastructure.
<!-- audit: compile-status=✅ (suricata -T exit 0, "Configuration provided was successfully loaded"); uses Suricata dot-notation buffers (dns.query, http.host, http.uri); all three rules tested together; dns.query matches the query name directly without label-length encoding -->
<!-- revision: moved SIDs from 2100201-2100203 (ET reserved range) to 1000201-1000203 (local/custom range) to avoid collision with Emerging Threats ruleset -->

**Compile: ✅** | **Confidence: high**

```
alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to dnslog.cn (Adoptium Temurin Compromise Callback)"; flow:to_server; dns.query; content:"dnslog.cn"; nocase; fast_pattern; classtype:trojan-activity; reference:url,thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html; reference:url,www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin; metadata:author Actioner, created_at 2026-12-25; sid:1000201; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to 93ymtz.dnslog.cn (Adoptium Temurin Specific Callback)"; flow:to_server; dns.query; content:"93ymtz.dnslog.cn"; nocase; fast_pattern; classtype:trojan-activity; reference:url,thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html; metadata:author Actioner, created_at 2026-12-25; sid:1000202; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - HTTP Request to dnslog.cn with Adoptium Probe Path"; flow:established,to_server; http.host; content:"dnslog.cn"; fast_pattern; http.uri; content:"/probe957"; classtype:trojan-activity; reference:url,thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html; metadata:author Actioner, created_at 2026-12-25; sid:1000203; rev:1;)
```

### Snort (v2.9): HTTP Detection for dnslog.cn Callback

Two Snort 2.9 rules detecting HTTP traffic to the dnslog.cn domain and the probe957 URI path.
<!-- audit: compile-status=✅ (snort -T exit 0, "Snort successfully validated the configuration"); Snort 2.9 format uses tcp protocol with $HTTP_PORTS; rule 1 uses http_header to constrain match to Host header and reduce FPs; validated with classification.config included -->
<!-- revision: moved SIDs from 2100301-2100302 (ET reserved range) to 1000301-1000302 (local/custom range); added http_header modifier to rule 1 to constrain dnslog.cn match to HTTP Host header and reduce false positives -->

**Compile: ✅** | **Confidence: high**

```
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - HTTP Request to dnslog.cn Host (Adoptium Temurin Compromise)"; flow:established,to_server; content:"dnslog.cn"; nocase; fast_pattern; http_header; classtype:trojan-activity; reference:url,thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html; reference:url,www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin; metadata:author Actioner, created 2026-12-25; sid:1000301; rev:1;)

alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - HTTP Request with Adoptium Probe957 Path Pattern"; flow:established,to_server; content:"/probe957"; fast_pattern; classtype:trojan-activity; reference:url,thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html; metadata:author Actioner, created 2026-12-25; sid:1000302; rev:1;)
```

## Lessons Learned

1. **Bot accounts are high-value targets.** Bot accounts with broad write access across multiple repositories represent a single point of compromise that can cascade into full supply chain attacks. Branch protection rules must apply to bots equally, and signing keys should never be accessible through CI environment variables.

2. **Log masking is not a security boundary.** GitHub's log masking can be trivially bypassed by encoding secrets in decimal, hex, or other formats. Organizations should treat CI logs as potentially containing secrets and implement post-hoc scanning for encoded credential patterns.

3. **Four minutes is enough.** The altered marketplace listing was live for only ~4 minutes, but in an automated CI/CD world, that window could affect any pipeline that happened to fetch the JDK during that period. Supply chain integrity requires cryptographic verification at every step, not just at publishing time.

4. **Separation of signing keys from CI is essential.** The marketplace signing key stored as a GitHub Actions secret was directly exfiltrated. Signing operations should be performed via isolated signing services (e.g., Sigstore, HSM-backed signers) where the private key is never exposed to CI runners.

## Sources

<!-- Every source MUST be a markdown link [Name](URL). A source without a URL is a bug. -->

- [The Hacker News: Leaked Adoptium Key Used to Sign](https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html) — Primary news report on the incident
- [StepSecurity: Adoptium CI Compromise Analysis](https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin) — Detailed technical timeline of 61 commits, secret exfiltration techniques, and Azure/Jenkins probing
- [SafeDep: Adoptium CI Secrets Exposure](https://safedep.io/blog/adoptium-ci-secrets) — Independent analysis of compromised repositories, Docker Hub probes, and marketplace listing manipulation
- [Adoptium Infrastructure Issue #4634](https://github.com/adoptium/infrastructure/issues/4634) — Public disclosure issue filed by SafeDep
- [Adoptium Marketplace-Data PR #336](https://github.com/adoptium/marketplace-data/pull/336) — The malicious pull request that altered the Temurin 17 download link
- [Marketplace-Data Altered Listing Commit](https://github.com/adoptium/marketplace-data/commit/04da77a6724704f9558889340dc55a3bd1d74e36) — Merge commit for the altered listing
- [API Probe Commit on Production Branch](https://github.com/adoptium/api.adoptium.net/commit/018ab4d1555a9d9d90bb39c0cd2af13fd9aeb57b) — Azure OIDC probe pushed to production
- [Adoptium Statement on X](https://x.com/adoptium/status/2136177602809225510) — Official Adoptium response confirming secret rotation and API offline
- [Adoptium Signed Commits Discussion](https://adoptium.net/news/2026/12/require-signed-commits-community-discussion) — Community discussion on requiring signed commits
- [Adoptium GPG Verification Guide](https://adoptium.net/installation/gpg-verification/) — Official GPG key and verification instructions
- [Temurin 17.0.21.1+2 Official Release](https://github.com/adoptium/temurin17-binaries/releases/tag/jdk-17.0.21.1%2B2) — Legitimate release artifacts for hash verification
- [Trino CI Mitigation Commit](https://github.com/trinodb/trino/commit/f7a76563a23a3445b46b785b5c9fc26dc61379dc) — Downstream project disabling Temurin 28-ea CI job
- [Private Advisory GHSA-wwxf-734h-8m89](https://github.com/adoptium/ci-jenkins-pipelines/security/advisories/GHSA-wwxf-734h-8m89) — Private GitHub Security Advisory on ci-jenkins-pipelines (access restricted)

---
*Report generated by Actioner*
