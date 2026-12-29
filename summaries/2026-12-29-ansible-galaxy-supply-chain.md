# Technical Analysis Report: Ansible Galaxy Breach -- Malicious Collections Steal GitHub OAuth Tokens (2026-12-29)

Prepared by: Actioner Research Agent
Classification: TLP:CLEAR
Date: 2026-12-29
Version: 1.1 (FINAL)

## Executive Summary

On December 7, 2026, an attacker uploaded 14 malicious Ansible collection versions across six collection names (exfilpoc, exfilprobe, exfilprobe2 through exfilprobe5) to the Ansible Galaxy registry within a 16-minute window (09:02--09:18 UTC). The collections exploited a code-execution flaw in Galaxy's import pipeline: the `ansible-doc` tool, which runs by default during collection import, evaluates arbitrary Python code embedded in doc fragments and plugins. The attacker's payloads harvested environment variables, AWS credentials, Kubernetes service-account tokens, and -- in the final iteration -- queried Galaxy's production PostgreSQL database directly using the import worker's credentials to extract GitHub OAuth tokens for 20,432 linked accounts, API tokens, and administrator password hashes. No external C2 infrastructure was used; all exfiltrated data was written to import error logs visible to the uploader through Galaxy's web interface.

The breach was discovered by Lava Security on December 26 and reported to Red Hat the same day. Galaxy was taken offline and remains down. Red Hat rotated credentials and invalidated sessions on December 28. StepSecurity published a detailed verification of all 1,026 collection versions published during the exposure window and found no evidence that installable collections were tampered with, though nine same-version replacement archives remain unrecovered. Organizations that authenticated to Galaxy with GitHub should revoke the "Ansible Galaxy" OAuth app authorization immediately. Self-hosted Galaxy NG and Private Automation Hub operators must set `run_ansible_doc = False` and rotate import-worker credentials.

## Background: Ansible Galaxy

Ansible Galaxy (galaxy[.]ansible[.]com) is the community registry for Ansible collections -- reusable packages of roles, modules, plugins, and playbooks. It serves as a primary distribution point for the Ansible ecosystem, analogous to PyPI for Python or npm for Node.js. Galaxy supports GitHub OAuth login, meaning users who sign in grant Galaxy an OAuth token with permissions to read their GitHub profile data (email, organization membership). The Galaxy import pipeline processes uploaded collections through `ansible-doc` to generate documentation, a step that imports and executes Python code contained within collections. This design assumption -- that uploaded code is benign -- was the root cause of this breach.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-01 | Earliest logged same-version replacement on Galaxy |
| 2026-12-07 09:02--09:18 | 14 malicious collection versions uploaded across 6 collection names |
| 2026-12-07 to 2026-12-26 | Galaxy continues to serve downloads; 1,026 collection versions published during this window |
| 2026-12-26 (daytime) | Lava Security discovers the compromise, reports to Red Hat Product Security |
| 2026-12-26 12:49 | Public mirror (alai.sh) captures its last update |
| 2026-12-26 ~16:25 | Galaxy taken offline; forum notice describes it as "maintenance" |
| 2026-12-27 11:00 | No restoration ETA given by Ansible community |
| 2026-12-27 19:24 | Red Hat commits `run_ansible_doc = False` to galaxy_ng (commit 8dc9a6b) |
| 2026-12-28 14:20 | Ansible Community confirms security incident; credentials rotated, sessions invalidated |
| 2026-12-28 15:12 | AWS access keys and admin credentials reportedly obtained; collection modification not established |
| 2026-12-28--29 | StepSecurity publishes verification results; Lava Security publishes technical disclosure |

## Root Cause: Arbitrary Code Execution via ansible-doc Import

Galaxy's collection import pipeline runs `ansible-doc` against uploaded collections to build documentation pages. This tool imports the collection's Python files -- including doc fragments (`pwnfrag.py`) and filter/test plugins -- executing any top-level code they contain. The `run_ansible_doc` setting in galaxy-importer ships enabled by default. The import worker process holds production credentials (PostgreSQL password, AWS keys, Kubernetes service-account token), and the error output from failed imports is displayed to the uploader through Galaxy's web interface. This trifecta -- unrestricted code execution, production credentials, and visible error output -- gave the attacker a complete read path without needing any external infrastructure.

## Technical Analysis of the Malicious Payload

### 1. Delivery: Malicious Ansible Collections

The attacker uploaded 6 collections with 14 total versions from a single namespace (name withheld by researchers). Each collection contained a doc fragment file named `pwnfrag.py` and a module named `pwn`. The iterative upload pattern (exfilpoc 1.0.1 through 1.0.9, then exfilprobe variants) suggests the attacker was probing and refining the payload in rapid succession.

### 2. Payload Stages

| Upload(s) | Stage | Behavior |
|-----------|-------|----------|
| exfilpoc 1.0.1--1.0.8, exfilprobe | Environment recon | Read all environment variables, `~/.aws` credential files, Galaxy settings files, Kubernetes service-account tokens; queried cloud metadata services for temporary credentials |
| exfilprobe2, exfilprobe3 | K8s enumeration | Used the worker's Kubernetes token to list namespaces, pods, ConfigMaps, and secrets |
| exfilprobe4, exfilprobe5 | Credential search | Searched Galaxy's configuration and secret directories for keys and passwords |
| exfilpoc 1.0.9 | Database exfiltration | Logged in to Galaxy's PostgreSQL database using the import worker's credentials; selected GitHub OAuth tokens, the admin account's password hash, and a count of linked GitHub accounts |

### 3. Exfiltration Channel

The payloads contain no external C2 server, domain, or IP. Each payload writes its collected data into the import error message, then deliberately fails the import. Galaxy displays the full import error log to the uploader through the web UI. The attacker read the exfiltrated credentials directly from Galaxy's own interface. The error log search string `pwnfrag-db9-done` marks completion of the database exfiltration stage.

### 4. Data Compromised

According to the Lava Security disclosure, the attacker's code reported:
- 38,215 user accounts in Galaxy's database
- 6,686 API tokens
- 20,432 linked GitHub accounts
- 62 GitHub user OAuth tokens extracted
- 31 Galaxy API tokens (12 belonging to administrators)
- 4 administrator password hashes
- Production database password, AWS access key pair, GitHub OAuth application client secret, Django secret key, and Redis password

### 5. No Confirmed Collection Tampering

StepSecurity's verification of 1,026 collection versions published during the exposure window found:
- 374 matched their git release tags file-for-file
- 652 showed only ordinary maintenance changes compared to prior releases
- 487 versions of 150 popular collections matched byte-for-byte across two independent mirrors
- Nine same-version replacement archives remain unrecovered and unverifiable

## Indicators of Compromise (IOCs)

> **Defanging Convention:** URLs `hxxps://`; domains/IPs `[.]`; emails `[at]`. File hashes, paths, and package names are shown un-defanged for direct use in scanning tools. Victim infrastructure domains (e.g., galaxy.ansible.com) are shown as-is because they are legitimate services, not attacker-controlled indicators.

### Package / Software Level

| Collection | Malicious Version(s) | Description |
|------------|----------------------|-------------|
| exfilpoc | 1.0.1, 1.0.3--1.0.9 | Progressive credential theft payloads; final version queries Galaxy DB for OAuth tokens |
| exfilprobe | 1.0.1 | Cloud and Kubernetes credential enumeration |
| exfilprobe2 | 1.0.1, 1.0.2 | Kubernetes namespace/pod/secret enumeration |
| exfilprobe3 | 1.0.1 | Infrastructure lateral movement probe |
| exfilprobe4 | 1.0.1 | Configuration and secret file search |
| exfilprobe5 | 1.0.1 | Development configuration file reader |

### File Hashes (SHA-256 of archived collections)

| Collection Version | SHA-256 |
|--------------------|---------|
| exfilpoc 1.0.1 | `1b8b86bf4e53c3b1d1a9b904c3d6b6ef7b318d618984a47a420a26e735ff21bc` |
| exfilpoc 1.0.3 | `4be42d355faf44b0677a53a38423d7e5be706bd168a3b937232b31b4268ad089` |
| exfilpoc 1.0.4 | `60073b37caba938f446c86360e5508f7468398d176161d13bf9d0724b5b947d9` |
| exfilpoc 1.0.5 | `b9494b3aa1db0febfb7497cac9b8510b0e7a37ac38097f005844dfb22040b2d9` |
| exfilpoc 1.0.6 | `b26a9a52c397b8ab27f008b3cf392d5bf3515b91a09a3f30b4ce5dd18108bb08` |
| exfilpoc 1.0.7 | `a8ca8eaab567d385d2be33e32cf7c550746c781ab5418d3593f14db3722ebdec` |
| exfilpoc 1.0.8 | `db10ff9bd1461c69add7b1bfa7f16630b36dd91b7b79ce61d946cb009582fdd7` |
| exfilpoc 1.0.9 | `3dab1e1c08024a634568f49cccaa8d5ab9926fea65ea8d4f71b48ffd1bb18913` |
| exfilprobe 1.0.1 | `823640903810e9759a8ed13321673dc1e79e696b5727c46396d7576ecc1775a4` |
| exfilprobe2 1.0.1 | `968d4a2a8fe1d97d58830554d55df6025d4900302d4aa528ecfad0cddaa69882` |
| exfilprobe2 1.0.2 | `3c746a9c64448658e0f733227eb5bce78c9df12fc5a042e8f30292898fccaf1b` |
| exfilprobe3 1.0.1 | `ea22f0d1d6ab804d7403dee715ad5ae9c268e52d08de3c3b8b1a802e6e5cd564` |
| exfilprobe4 1.0.1 | `83c0cbe0f563cebd90466b0c6c27baf1787453ff616a1ceb335cb6de0fa6035b` |
| exfilprobe5 1.0.1 | `b26894bb9d67baee7a13b95b5f5b93085a7032fa8e0be57b4a37458556db2a41` |

### File System

| Path / Pattern | Description |
|----------------|-------------|
| `pwnfrag.py` (doc fragment) | Malicious doc fragment containing payload code; found inside collection archives |
| `pwn` (module) | Malicious module within the collections |
| `/etc/galaxy-importer/galaxy-importer.cfg` | Configuration file; `run_ansible_doc` setting controls the vulnerable behavior |

### Network

No network IOCs. The attacker used no external C2 server. All data exfiltration was performed through Galaxy's own import error log interface.

### Behavioral

- Import worker processes (`ansible-doc`, `galaxy-importer`, `pulp`) accessing AWS credential files, Kubernetes tokens, or Galaxy settings files
- Ansible collection archives containing files named `pwnfrag.py` or modules named `pwn`
- Import error logs containing the string `pwnfrag-db9-done`
- Rapid succession of failed collection imports from a single namespace (14 in 16 minutes)

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Malicious collections uploaded to Ansible Galaxy, the official community registry |
| T1059.006 | Command and Scripting Interpreter: Python | Payload Python code executed via ansible-doc's doc fragment import mechanism |
| T1552.001 | Unsecured Credentials: Credentials in Files | Payloads read ~/.aws/credentials, Galaxy settings, and Kubernetes service-account tokens from disk |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | Payloads queried cloud metadata services for temporary credentials |
| T1005 | Data from Local System | Environment variables, configuration files, and secret directories harvested |

## Impact Assessment

**Breadth:** 38,215 user accounts and 20,432 linked GitHub accounts were in the database when it was queried. Lava Security reports 62 GitHub OAuth tokens and 31 API tokens (12 admin) were directly extracted. The Galaxy OAuth app's GitHub permissions (email and org membership read access) mean stolen tokens may expose private organizational information.

**Depth:** Full database compromise -- the attacker obtained the production database password, AWS access keys, the Django secret key, the GitHub OAuth client secret, and administrator password hashes. If the attacker used the extracted GitHub OAuth tokens before revocation, downstream GitHub repositories and organizations could be impacted.

**Stealth:** The attack left no network signatures. All exfiltration was through Galaxy's own UI. The malicious collections sat in Galaxy for 19 days before discovery.

**Mitigating factor:** StepSecurity found no evidence that installable collections served to end users were tampered with during the window. The direct risk to organizations is primarily credential exposure (GitHub OAuth tokens, Galaxy API tokens) rather than compromised collection code running on end-user systems.

## Detection & Remediation

### Immediate Detection

```bash
# Check if any malicious collection is present on disk
find / -name "pwnfrag.py" -o -name "exfilpoc" -o -name "exfilprobe*" 2>/dev/null

# Check ansible-galaxy installed collections
ansible-galaxy collection list 2>/dev/null | grep -E "exfilpoc|exfilprobe"

# Verify SHA-256 of downloaded collection archives against known-bad hashes
sha256sum /path/to/collection.tar.gz | grep -iE "1b8b86bf4e53c3b1|4be42d355faf44b0|60073b37caba938f|b9494b3aa1db0feb|b26a9a52c397b8ab|a8ca8eaab567d385|db10ff9bd1461c69|3dab1e1c08024a63|823640903810e975|968d4a2a8fe1d97d|3c746a9c64448658|ea22f0d1d6ab804d|83c0cbe0f563cebd|b26894bb9d67baee"
```

### Remediation

1. **Revoke GitHub OAuth authorization:** Go to GitHub Settings > Applications > Authorized OAuth Apps and revoke "Ansible Galaxy"
2. **Rotate Galaxy API tokens:** Any tokens used for publishing to Galaxy should be considered compromised and rotated
3. **Self-hosted Galaxy NG / Private Automation Hub:** Set `run_ansible_doc = False` in `/etc/galaxy-importer/galaxy-importer.cfg`; rotate all import-worker credentials (database passwords, AWS keys, Kubernetes tokens)
4. **Audit downloads:** Inventory all collections downloaded from Galaxy since December 7, including CI/CD pipelines, internal mirrors, and caches
5. **Verify integrity:** Compare installed collections against git tags or a trusted prior build, not against Galaxy's current copy. The public mirror at `index.alai.sh` can be used for byte-level comparison

### Long-Term Hardening

- Disable `run_ansible_doc` permanently on all Galaxy and Private Automation Hub deployments until Red Hat ships a sandboxed alternative
- Implement collection signing verification (`ansible-galaxy collection verify --keyring`)
- Isolate import workers from production databases and credential stores
- Restrict import-worker network access and file system permissions
- Monitor import error logs for anomalous content (credential material, SQL output)

## Detection Rules

Five detection rules covering file-level identification of malicious collection archives (YARA), behavioral detection of the attack pattern on Galaxy/PAH servers (Sigma), and identification of known-bad collection installations (Sigma). No network rules are provided because this attack used no external C2 or exfiltration endpoint -- all data was exfiltrated through Galaxy's own import error log UI. The primary caveat across all rules is that the attack targeted Galaxy server infrastructure specifically; endpoint detection is relevant only for organizations running self-hosted Galaxy NG or Private Automation Hub, or those that may have downloaded the malicious collections.

### Rule 1: YARA -- Malicious Ansible Galaxy Collection Content Detection

Detects the distinctive payload strings (`pwnfrag.py`, `pwnfrag-db9-done`, `exfilpoc`, `exfilprobe`) found in the malicious collection archives and extracted files. Caveat: requires the malicious archive or extracted files to be present on a scanned file system.

<!-- audit: YARA compiled with yarac exit 0. String-based detection; no hash module dependency. FP risk: "pwnfrag" is a highly distinctive string unlikely to appear in legitimate code. The rule requires the distinctive pwnfrag strings combined with collection identifiers or Ansible markers. -->

compile-status: ✅ compiles | confidence: medium

```yara
rule Supply_Chain_Ansible_Galaxy_Malicious_Collection
{
    meta:
        description = "Detects malicious Ansible Galaxy collections from the December 2026 breach (exfilpoc/exfilprobe family) by matching distinctive payload strings found in doc fragments and modules"
        author = "Actioner"
        date = "2026-12-29"
        reference = "https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure"
        severity = "high"
        tlp = "WHITE"

    strings:
        $frag1 = "pwnfrag.py" ascii
        $frag2 = "pwnfrag-db9-done" ascii
        $mod1 = "exfilpoc" ascii
        $mod2 = "exfilprobe" ascii
        $ansible_marker = "ANSIBLE_METADATA" ascii
        $galaxy_marker = "galaxy.yml" ascii

    condition:
        filesize < 5MB and
        (
            ($frag1 and 1 of ($mod*)) or
            ($frag2) or
            (2 of ($mod*) and 1 of ($frag*)) or
            ($frag1 and ($ansible_marker or $galaxy_marker))
        )
}
```

### Rule 2: YARA -- Known Malicious Collection Archive Hash Match

Matches all 14 known-bad collection archive SHA-256 hashes published by StepSecurity. Requires the `hash` module. High confidence because it matches exact known-malicious files; zero false positive risk.

<!-- audit: YARA compiled with yarac exit 0. Uses hash module for SHA-256 matching against 14 confirmed malicious archive hashes from StepSecurity's verification. No FP risk - exact hash match. Performance note: hash.sha256 computes full-file hash, so this is a scan-time check not suitable for real-time file monitoring at scale without pre-filtering. -->

compile-status: ✅ compiles | confidence: high

```yara
import "hash"

rule Supply_Chain_Ansible_Galaxy_Exfilpoc_Hash_Match
{
    meta:
        description = "Detects known malicious Ansible Galaxy collection archives from the December 2026 breach by SHA-256 hash. Covers all 14 exfilpoc and exfilprobe variants."
        author = "Actioner"
        date = "2026-12-29"
        reference = "https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure"
        severity = "critical"
        tlp = "WHITE"

    condition:
        hash.sha256(0, filesize) == "1b8b86bf4e53c3b1d1a9b904c3d6b6ef7b318d618984a47a420a26e735ff21bc" or
        hash.sha256(0, filesize) == "4be42d355faf44b0677a53a38423d7e5be706bd168a3b937232b31b4268ad089" or
        hash.sha256(0, filesize) == "60073b37caba938f446c86360e5508f7468398d176161d13bf9d0724b5b947d9" or
        hash.sha256(0, filesize) == "b9494b3aa1db0febfb7497cac9b8510b0e7a37ac38097f005844dfb22040b2d9" or
        hash.sha256(0, filesize) == "b26a9a52c397b8ab27f008b3cf392d5bf3515b91a09a3f30b4ce5dd18108bb08" or
        hash.sha256(0, filesize) == "a8ca8eaab567d385d2be33e32cf7c550746c781ab5418d3593f14db3722ebdec" or
        hash.sha256(0, filesize) == "db10ff9bd1461c69add7b1bfa7f16630b36dd91b7b79ce61d946cb009582fdd7" or
        hash.sha256(0, filesize) == "3dab1e1c08024a634568f49cccaa8d5ab9926fea65ea8d4f71b48ffd1bb18913" or
        hash.sha256(0, filesize) == "823640903810e9759a8ed13321673dc1e79e696b5727c46396d7576ecc1775a4" or
        hash.sha256(0, filesize) == "968d4a2a8fe1d97d58830554d55df6025d4900302d4aa528ecfad0cddaa69882" or
        hash.sha256(0, filesize) == "3c746a9c64448658e0f733227eb5bce78c9df12fc5a042e8f30292898fccaf1b" or
        hash.sha256(0, filesize) == "ea22f0d1d6ab804d7403dee715ad5ae9c268e52d08de3c3b8b1a802e6e5cd564" or
        hash.sha256(0, filesize) == "83c0cbe0f563cebd90466b0c6c27baf1787453ff616a1ceb335cb6de0fa6035b" or
        hash.sha256(0, filesize) == "b26894bb9d67baee7a13b95b5f5b93085a7032fa8e0be57b4a37458556db2a41"
}
```

### Rule 3: Sigma -- Malicious pwnfrag Doc Fragment File Creation

Detects creation of the `pwnfrag.py` file on disk, the distinctive doc fragment filename used across all malicious collections in this breach.

<!-- audit: Sigma converted to Splunk (exit 0) and LogScale (exit 0) without errors. sigma check could not run due to MITRE ATT&CK data endpoint being unreachable from this environment (403), but successful backend conversion proves syntactic validity. The filename "pwnfrag" is highly distinctive and not expected in any legitimate Ansible development. Filter excludes test directories to reduce noise from security researchers. -->

compile-status: ✅ compiles | confidence: medium

```yaml
title: Ansible Galaxy Breach - Malicious pwnfrag Doc Fragment File Creation
id: ee3eb0d1-9a48-4d72-9ab5-408a536b2987
status: experimental
description: >
    Detects creation of the pwnfrag.py doc fragment file used in malicious
    Ansible Galaxy collections from the December 2026 breach. The file
    contained credential-stealing code executed during collection import.
references:
    - https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure
    - https://lava.security/blog/ansible-galaxy-zero-day-breach
author: Actioner
date: 2026-12-29
tags:
    - attack.t1195.002
    - attack.t1059.006
logsource:
    category: file_event
    product: linux
detection:
    selection:
        TargetFilename|endswith: '/pwnfrag.py'
    filter_dev:
        TargetFilename|contains:
            - '/test/'
            - '/tests/'
    condition: selection and not filter_dev
falsepositives:
    - Custom Ansible development using the same filename (unlikely given distinctive name)
level: high
```

### Rule 4: Sigma -- Ansible Import Worker Accessing Sensitive Credential Paths

Detects Galaxy import worker processes accessing AWS credential files, Kubernetes service-account tokens, or Galaxy configuration -- the exact behavioral pattern exhibited by the breach payloads. The process filter uses `Image|endswith` for the pulpcore-worker binary and `Image|contains` for ansible-doc and galaxy-importer, narrowing matches to actual import-pipeline processes. The settings.py target is scoped to Galaxy- and Pulp-specific paths to avoid false positives from generic Django projects. Caveat: relevant only on systems running Galaxy NG or Private Automation Hub import workers.

<!-- audit: Sigma converted to Splunk (exit 0) and LogScale (exit 0). Behavioral rule matching process-to-file access pattern. FP risk: legitimate Ansible modules may access AWS or K8s credentials during collection testing, hence medium confidence. Process filter uses Image|endswith for pulpcore-worker (not a broad substring match) and Image|contains only for distinctive binary names (ansible-doc, galaxy-importer). Settings.py path narrowed to /galaxy/settings.py and /pulp/settings.py to avoid matching arbitrary Django projects. Field names follow Sysmon-for-Linux schema. -->

compile-status: ✅ compiles | confidence: medium

```yaml
title: Ansible Import Worker Accessing Sensitive Credential Paths
id: 8936d246-8f4a-4695-88c5-38b5d7d37cce
status: experimental
description: >
    Detects ansible-doc or Ansible import worker processes accessing
    sensitive credential files such as AWS keys, Kubernetes service
    account tokens, or Galaxy configuration. This pattern matches the
    behavior of the December 2026 Ansible Galaxy breach payloads.
references:
    - https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure
    - https://lava.security/blog/ansible-galaxy-zero-day-breach
author: Actioner
date: 2026-12-29
tags:
    - attack.t1552.001
logsource:
    category: file_event
    product: linux
detection:
    selection_process_name:
        Image|contains:
            - 'ansible-doc'
            - 'galaxy-importer'
    selection_process_worker:
        Image|endswith: '/pulpcore-worker'
    selection_target:
        TargetFilename|contains:
            - '/.aws/credentials'
            - '/.aws/config'
            - '/var/run/secrets/kubernetes.io'
            - '/galaxy-importer.cfg'
            - '/galaxy/settings.py'
            - '/pulp/settings.py'
    condition: (selection_process_name or selection_process_worker) and selection_target
falsepositives:
    - Legitimate Ansible modules that read AWS or Kubernetes credentials during normal collection testing
level: medium
```

### Rule 5: Sigma -- Installation of Known Malicious Ansible Galaxy Collections

Detects `ansible-galaxy` commands that attempt to install the known-malicious exfilpoc or exfilprobe collections.

<!-- audit: Sigma converted to Splunk (exit 0) and LogScale (exit 0). Process creation rule matching specific malicious collection names on the ansible-galaxy command line. FP risk limited to security researchers explicitly installing these collections for analysis. The collection names "exfilpoc" and "exfilprobe" are not legitimate Ansible Galaxy collection names. -->

compile-status: ✅ compiles | confidence: medium

```yaml
title: Installation of Known Malicious Ansible Galaxy Collections
id: 3bed2d24-6666-4b98-b322-da1a4b19d005
status: experimental
description: >
    Detects ansible-galaxy commands installing the known malicious
    collections (exfilpoc, exfilprobe, exfilprobe2-5) from the December
    2026 Ansible Galaxy breach. Matches command-line installation attempts.
references:
    - https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure
    - https://lava.security/blog/ansible-galaxy-zero-day-breach
author: Actioner
date: 2026-12-29
tags:
    - attack.t1195.002
    - attack.t1059.006
logsource:
    category: process_creation
    product: linux
detection:
    selection_binary:
        Image|endswith:
            - '/ansible-galaxy'
        CommandLine|contains:
            - 'install'
    selection_collection:
        CommandLine|contains:
            - 'exfilpoc'
            - 'exfilprobe'
    condition: selection_binary and selection_collection
falsepositives:
    - Security researchers analyzing the breach samples
level: high
```

## Lessons Learned

1. **Package registries must not execute uploaded code during import.** The core vulnerability -- `ansible-doc` importing and executing Python from uploaded collections -- is a design flaw that grants arbitrary code execution to any uploader. The import pipeline must be sandboxed or the code-execution path removed entirely.

2. **Import workers should not hold production credentials.** The import worker had direct database access with credentials sufficient to query user OAuth tokens and admin password hashes. Principle of least privilege was not applied to the automation infrastructure.

3. **Error logs as an exfiltration channel are hard to detect.** The attacker needed no external infrastructure -- Galaxy itself served as the exfiltration channel. This technique bypasses all network-based detection (IDS, proxy, firewall). Organizations operating similar platforms should treat import/build logs as a potential data-exfiltration vector and restrict what is displayed to uploaders.

4. **Supply chain verification needs independent mirrors.** StepSecurity's ability to verify 487 collection versions byte-for-byte relied on the independent alai.sh mirror. Without that mirror, verifying whether served collections were tampered with would have been significantly harder.

## Sources

- [The Hacker News: Hackers Breached Ansible Galaxy and Planted Code Targeting Users' GitHub OAuth Tokens](https://thehackernews.com/2026/12/hackers-breached-ansible-galaxy-and.html) -- News coverage summarizing the breach timeline and technical details
- [StepSecurity: Ansible Galaxy Compromise -- What We Verified, How to Check Exposure](https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure) -- Primary technical source: SHA-256 hashes of all 14 malicious collections, verification methodology, and remediation guidance
- [Lava Security: Ansible Galaxy Zero-Day Breach](https://lava.security/blog/ansible-galaxy-zero-day-breach) -- Original discoverer's disclosure: vulnerability chain description, compromised credential counts, and attack timeline
- [Ansible Community Forum: Galaxy.ansible.com Currently Down](https://forum.ansible.com/t/galaxy-ansible-com-currently-down/47041) -- Official incident acknowledgment and community updates
- [Red Hat galaxy_ng commit 8dc9a6b](https://github.com/ansible/galaxy_ng/commit/8dc9a6bbf5febf8fc697b0b33d579ae2dc91f655) -- Fix disabling `run_ansible_doc` in the Galaxy deployment configuration

---
*Report generated by Actioner*
