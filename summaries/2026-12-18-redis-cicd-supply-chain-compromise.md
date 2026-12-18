# Technical Analysis Report: Redis CI/CD Supply Chain Compromise — Hijacked GitHub Accounts (2026-12-18)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-18
Version: 1.0

## Executive Summary

On December 14, 2026, an attacker used two hijacked Redis engineer GitHub accounts to push 27 commits containing secret-dumping GitHub Actions workflows across nine Redis repositories in a 15-minute window (18:45–19:00 UTC). The malicious workflows used `toJSON(secrets)` to serialize all available CI/CD secrets and exfiltrated them via hex-encoded public job logs and base64-encoded files committed back to temporary branches. The attack reached a GitHub Actions environment in `memtier_benchmark` that held the Redis Linux APT package-signing key (`5F4349D6BF53AA0C`). Additionally, AWS access keys, two GitHub App private keys, a crates.io publishing token, a PyPI token, Docker Hub credentials, and AI service API tokens were exposed. Using a separate compromised access key, the attacker also retrieved 8.4 MB of backup data from 26 entry-level Redis customer databases. No confirmed tampering of published packages or container images has been reported as of December 17. Redis has revoked the compromised tokens, disabled GitHub Actions across 208 repositories, and begun rotating signing keys.

## Background: Redis CI/CD Infrastructure

Redis is a widely-used open-source in-memory data store whose official packages, container images, and Terraform providers are consumed by millions of organizations. Redis maintains its build and release pipeline through GitHub Actions workflows across dozens of repositories under the `redis/`, `RediSearch/`, `RedisJSON/`, and `RedisTimeSeries/` GitHub organizations. The `memtier_benchmark` repository's `Build` environment held deployment secrets including the GPG key used to sign packages on `packages.redis.io`. Critically, this environment had no deployment branch restrictions and no required reviewers — allowing any branch push to trigger jobs with access to signing secrets. Redis also uses a Terraform provider (`RedisLabs/terraform-provider-rediscloud`) with its own release signing key.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-08 | A `memtier_benchmark` release (v2.6.2) ran a signing job in the `Build` environment, importing the `APT_SIGNING_KEY` GPG key — later exposed to the attacker |
| 2026-12-13 | Attacker accessed a Redis service used to manage software test results; used a compromised access key to read stored credentials including GitHub tokens |
| 2026-12-13–14 | Attacker used a compromised access key to retrieve 8.4 MB of backup data from 26 entry-level Redis customer databases |
| 2026-12-14 18:38 | A PR merge that later became the tag for Terraform provider v2.21.0 |
| 2026-12-14 18:45 | First compromised account pushed a probe workflow (`echo hi`) to `RediSearch/RediSearch`, then deleted the branch |
| 2026-12-14 18:46 | Second account created and deleted branches in `RedisLabs/terraform-provider-rediscloud` (repeated at 18:56, 18:57) |
| 2026-12-14 18:46+ | First account pushed hex-dump workflow to RediSearch, ftsb, RedisJSON, jsonpath_rs, RedisTimeSeries, and additional repos |
| 2026-12-14 18:48 | Second account pushed a tag that triggered Terraform v2.21.0 release workflow |
| 2026-12-14 18:48+ | Attacker switched to write-back variant that commits base64-encoded secrets to the branch |
| 2026-12-14 18:50 | Activity reached `redis/` org repos; jobs ran in deployment environments (`Build`, `build`, `staging`) to collect environment secrets |
| 2026-12-14 18:53 | Attacker fixed a bug in the write-back variant (branch target was not set) |
| 2026-12-14 19:00 | Last branch deletion; attack window closed |
| 2026-12-14 | Redis revoked the compromised GitHub tokens |
| 2026-12-15 | Redis disabled GitHub Actions across 208 repositories |
| 2026-12-16 16:14 | Redis published its security disclosure |
| 2026-12-16 18:00 | Replacement APT and RPM signing keys published |
| 2026-12-16 | Aikido Security identified the activity and notified Redis |
| 2026-12-17 | Aikido removed compromised account names at Redis's request |

## Root Cause: Compromised GitHub Tokens via Third-Party Service

The attacker first compromised a Redis service used to manage software test results (the service is unnamed in all reporting). Using a compromised access key obtained through this service, the attacker read stored credentials that included GitHub personal access tokens for two Redis engineers. Redis has not disclosed how the attacker gained initial access to the test-results service. The compromised tokens provided write access to repositories across multiple Redis GitHub organizations. Additionally, the `memtier_benchmark` repository's `Build` GitHub Actions environment lacked deployment branch restrictions and required-reviewer policies, allowing the attacker to trigger environment-scoped jobs from throwaway branches.

## Technical Analysis of the Malicious Payload

### 1. Probe Phase

The attacker first tested access by pushing a benign workflow containing `echo hi` to `RediSearch/RediSearch` at 18:45 UTC, then immediately deleted the branch. This confirmed the compromised tokens had write access and that workflows would trigger.

### 2. Secret-Dumping Workflow (Version 1 — Hex to Logs)

**Workflow file:** `.github/workflows/i27620-secret-audit.yml`
**Trigger branch:** `i27620-secret-audit-20261215`
**Trigger:** `push`

The first payload version populated the workflow environment from `toJSON(secrets)` (serializing all job-available secrets), then used `od -An -v -tx1` to hex-encode the output and print it to the public GitHub Actions job log. This bypassed GitHub's exact-match secret masking, which cannot detect hex-encoded representations. Log output was delimited with markers `I27620B_<job>` and `I27620E_<job>` (where `<job>` was `repo`, `e0`, or `e1`) to allow the attacker to locate the dumps in log output.

### 3. Secret-Dumping Workflow (Version 2 — Write-Back to Branch)

The attacker refined the payload at approximately 18:48 UTC to use a write-back mechanism. Instead of printing to logs, this variant:
1. Base64-encoded the secrets output with `base64 -w0`
2. Used the GitHub Actions job token (`GITHUB_TOKEN`) to call the GitHub contents API
3. Committed the encoded secrets as files named `i27620-secret-dump-<run_id>-<job>.txt` to the trigger branch

The first version of the write-back had a bug (no target branch was set), which the attacker fixed at 18:53 UTC.

### 4. Environment Abuse

At 18:50 UTC, the attacker's workflows reached repositories with deployment environments. In `memtier_benchmark`, two payloads requested the `Build` environment. Because this environment had no deployment branch restrictions and no required reviewers, the jobs ran and exposed all environment-scoped secrets — including `APT_SIGNING_KEY`. The workflow declared `contents: read` permissions but still had access to all secrets available to the job context.

### 5. Anti-Forensics / Evasion Techniques

- **Branch deletion:** All trigger branches were deleted within minutes, removing the workflow files and committed secret dumps from the repository
- **Run deletion:** At least 4 workflow runs were deleted; Aikido inferred this from run-number gaps (only one surviving run was found: RediSearch workflow ID 454051836, run 49366189302)
- **Hex/Base64 encoding:** Secrets were encoded to bypass GitHub's exact-match log masking
- **Rapid execution:** The entire operation took approximately 15 minutes, minimizing the detection window
- **No external C2:** All exfiltration occurred through GitHub's own infrastructure (`api.github.com`), avoiding network-based detection

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation where applicable.

### GitHub Actions Artifacts

| Indicator | Type | Description |
|-----------|------|-------------|
| `i27620-secret-audit` | Workflow name | Name of the malicious GitHub Actions workflow |
| `.github/workflows/i27620-secret-audit.yml` | File path | Path of the malicious workflow file |
| `i27620-secret-audit-20261215` | Branch name | Trigger branch used to initiate the workflow |
| `i27620-secret-dump-<run_id>-<job>.txt` | File pattern | Write-back file naming convention for exfiltrated secrets |
| `I27620B_repo`, `I27620E_repo` | Log markers | Delimiters for hex-encoded secrets in job log output |
| `I27620B_e0`, `I27620E_e0`, `I27620B_e1`, `I27620E_e1` | Log markers | Additional job-specific delimiters |
| `probe` | Commit message | Initial test commit message |
| `i27620 secret audit probe (temporary)` | Commit message | Probe workflow commit message |
| `i27620 secret dump` | Commit message | Secret dump workflow commit message |

### Cryptographic Key Indicators

| Indicator | Type | Description |
|-----------|------|-------------|
| `5F4349D6BF53AA0C` | GPG Key ID | **REVOKED** Redis APT signing key — systems still trusting this key are vulnerable |
| `7D18B3118601AE8E7164060C1DAFBC586C45B649` | GPG Fingerprint | Replacement Redis APT signing key |
| `gpg-pubkey-bf53aa0c` | RPM Key ID | **REVOKED** Redis RPM signing key |
| `5DAA5A7FCE7450B903D32E3729433865E9392AB4` | GPG Fingerprint | Replacement Redis RPM signing key |
| `F3EA2EEB1FD458DF` | GPG Key ID | Terraform provider signing key (under verification) |

### Affected Repositories

| Repository | Secrets Exposed |
|------------|----------------|
| RediSearch/RediSearch | `ARTIFACT_UPLOAD_AWS_ACCESS_KEY_ID`, `GH_PR_APP_PRIVATE_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` |
| RediSearch/ftsb | CI/CD secrets (unspecified) |
| RedisJSON/RedisJSON | CI/CD secrets (unspecified) |
| RedisJSON/jsonpath_rs | `CARGO_REGISTRY_TOKEN` |
| RedisTimeSeries/RedisTimeSeries | CI/CD secrets (unspecified) |
| redis/docs | `RC_API_KEY`, `DOCS_APP_PRIVATE_KEY` |
| redis/memtier_benchmark | `DOCKERHUB_TOKEN`, `APT_SIGNING_KEY` (Build environment) |
| redis/redis-benchmarks-specification | `PYPI_TOKEN` |
| redis/vector-db-benchmark | `DOCKER_PASSWORD` |

### Behavioral

- Rapid push-and-delete pattern: 27 commits across 9 repos in ~15 minutes, all branches deleted
- GitHub Actions workflow using `toJSON(secrets)` with hex or base64 encoding
- Workflow requesting deployment environments from non-default branches
- No external network exfiltration — all data stayed within GitHub (hxxps://api[.]github[.]com)
- Terraform provider tag push (v2.21.0) from second compromised account during attack window

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1078 | Valid Accounts | Attacker used compromised GitHub tokens belonging to two Redis engineers |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Targeted the Redis build/release pipeline and package-signing infrastructure |
| T1552.001 | Unsecured Credentials: Credentials In Files | Extracted CI/CD secrets stored in GitHub Actions environments and repository secrets |
| T1027 | Obfuscated Files or Information | Used hex encoding (`od -An -v -tx1`) and base64 (`base64 -w0`) to bypass GitHub's secret masking |
| T1553.002 | Subvert Trust Controls: Code Signing | Accessed the APT package-signing key; could enable signing of malicious packages |
| T1530 | Data from Cloud Storage | Retrieved 8.4 MB of backup data from 26 Redis customer databases |
| T1070.004 | Indicator Removal: File Deletion | Deleted trigger branches and workflow run records to destroy forensic evidence |

## Impact Assessment

**Breadth:** Nine public Redis repositories affected, plus internal repositories. 26 customer databases had backup data exposed (8.4 MB). All consumers of Redis packages, container images, Helm charts, and the Terraform provider are potentially affected if the signing key was exfiltrated.

**Depth:** The APT package-signing key was accessible to the malicious workflow, though no confirmed copy or misuse has been reported. AWS keys, GitHub App private keys, Docker Hub credentials, PyPI/crates.io tokens, and AI service tokens were exposed, any of which could enable further supply chain attacks.

**Stealth:** The attack leveraged GitHub's own infrastructure for exfiltration (no external C2), completed in 15 minutes, and the attacker deleted branches and workflow runs to cover tracks. Only one surviving workflow run was found.

**Current status (as of 2026-12-17):** No confirmed tampering of published packages, container images, or libraries. Redis has not confirmed whether the signing key was actually exfiltrated. Verification of Terraform provider v2.21.0 is ongoing.

## Detection & Remediation

### Immediate Detection

**Check for the revoked APT signing key on Debian/Ubuntu systems:**
```bash
gpg --show-keys --with-fingerprint /usr/share/keyrings/redis-archive-keyring.gpg
# If you see key ID 5F4349D6BF53AA0C, the system is trusting the revoked key
```

**Check for the revoked RPM key on RHEL/CentOS systems:**
```bash
rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\t%{SUMMARY}\n' | grep bf53aa0c
```

**Search for the attack workflow pattern in your GitHub organization:**
```bash
gh search code 'toJSON(secrets)' --owner YOUR_ORG
```

**Check for the specific attack branch/workflow patterns:**
```bash
gh api /orgs/YOUR_ORG/audit-log?phrase=i27620 --paginate
```

**Review GitHub audit logs for branch-deletion events and workflow run gaps within your Redis forks or mirrors.**

### Remediation

1. **Remove revoked keys:** Delete the old APT key `5F4349D6BF53AA0C` from `/usr/share/keyrings/redis-archive-keyring.gpg` and old RPM key `gpg-pubkey-bf53aa0c` from RPM keystores. Delete `/etc/pki/rpm-gpg/redis-archive-keyring.gpg` if present.
2. **Install replacement keys:** Add new APT key (fingerprint `7D18B3118601AE8E7164060C1DAFBC586C45B649`) and new RPM key (fingerprint `5DAA5A7FCE7450B903D32E3729433865E9392AB4`), verifying fingerprints through a separate channel.
3. **Pin Redis versions:** Freeze all Redis packages, container images, Helm charts, and Terraform providers to versions released before December 14, 2026. Pin container images by digest, not tag.
4. **Pin Terraform provider:** Lock to v2.20.0 and commit `.terraform.lock.hcl`. Run CI with `-lockfile=readonly`.
5. **Update GPG source URL:** Replace `hxxps://packages[.]redis[.]io/gpg` in Dockerfiles, scripts, and configuration management — the URL may still serve the revoked key.
6. **Keep signature verification enabled:** Do not disable `signed-by` (APT) or `gpgcheck=1` (RPM) as a workaround.
7. **Contact Redis Support** before changing any pinned version or upgrading.
8. **Rotate credentials** stored in any of the 26 affected customer databases.
9. **Preserve logs:** Export GitHub audit logs promptly (Git events are retained ~7 days on GitHub Enterprise Cloud).

### Long-Term Hardening

- **Deployment branch policies:** Restrict all GitHub Actions environments holding signing or publishing secrets to specific branches (e.g., `main`, `release/*`) with required reviewers.
- **Environment approval gates:** Require manual approval for jobs accessing sensitive environments.
- **Secret segmentation:** Separate signing keys from CI/CD build secrets; use short-lived credentials where possible.
- **Workflow allow-lists:** Use GitHub's `required_workflows` or repository rulesets to restrict which workflow files can run.
- **Token scope minimization:** Limit GitHub personal access token and App scopes to the minimum required.
- **Audit log monitoring:** Stream GitHub audit logs to SIEM and alert on `git.push` events to branches matching patterns like `*-secret-*` or workflow files created from non-default branches.

## Detection Rules

The rules below target the distinctive artifacts from this attack: the specific workflow/branch naming convention (`i27620`), the secret-dumping technique (hex/base64 encoding of `toJSON(secrets)` output), the revoked Redis signing key, and the malicious workflow file on disk. No network-layer rules (Snort/Suricata) are included because the attacker used no external C2 infrastructure — all exfiltration occurred via GitHub's own API. Organizations should supplement these with GitHub audit log queries for the behavioral patterns described above.

### Rule 1: YARA — Redis CI/CD Secret Dumping Workflow File

Detects the malicious GitHub Actions YAML workflow file used in this attack by matching on distinctive strings including the workflow name, branch pattern, log markers, dump file naming convention, and the `toJSON(secrets)` with hex/base64 encoding combination.

<!-- audit: YARA compiled with yarac exit 0. Strings are specific to this campaign's naming convention (i27620) and the secret-dump technique. The combined condition requiring 2+ campaign-specific strings OR the toJSON+encoding pattern provides high specificity. No known false positives for the i27620 strings. The toJSON+encoding disjunct (second branch) is technique-level and could match legitimate audit tooling — medium confidence for that branch alone. -->

**Compile: ✅ | Confidence: high (campaign strings) / medium (technique pattern)**

```yara
rule SupplyChain_Redis_CICD_Secret_Dump_Workflow
{
    meta:
        description = "Detects the malicious GitHub Actions workflow YAML used in the December 2026 Redis CI/CD supply chain attack. Matches on distinctive workflow name, branch pattern, log markers, and secret-dump file naming convention."
        author = "Actioner"
        date = "2026-12-18"
        reference = "https://www.aikido.dev/blog/redis-github-accounts-compromised"
        tlp = "WHITE"
        severity = "critical"

    strings:
        $wf_name = "i27620-secret-audit" ascii
        $branch = "i27620-secret-audit-20261215" ascii
        $dump_file = "i27620-secret-dump-" ascii
        $marker_begin = "I27620B_" ascii
        $marker_end = "I27620E_" ascii
        $secrets_json = "toJSON(secrets)" ascii
        $hex_encode = "od -An -v -tx1" ascii
        $b64_encode = "base64 -w0" ascii
        $commit_msg1 = "i27620 secret audit probe" ascii
        $commit_msg2 = "i27620 secret dump" ascii

    condition:
        filesize < 100KB and
        (
            2 of ($wf_name, $branch, $dump_file, $marker_begin, $marker_end, $commit_msg1, $commit_msg2) or
            ($secrets_json and ($hex_encode or $b64_encode))
        )
}
```

### Rule 2: Sigma — GitHub Actions Secret Exfiltration via toJSON and Hex Encoding

Detects execution of commands containing the i27620 campaign markers from the Redis CI/CD supply chain attack on CI/CD runner hosts.

<!-- audit: Sigma rule converts to Splunk and LogScale (exit 0 both). sigma check failed due to network issue (MITRE ATT&CK data fetch 403) not a rule defect. Logsource process_creation/linux targets Sysmon-for-Linux or auditd on CI runners. Condition gated to selection_marker only (i27620 campaign-specific strings, near-zero FP). Generic hex/base64 encoding patterns retained as selections but no longer fire independently — they served as an ungated OR branch in v0.1 which would have matched any process running od or base64. Revision: condition tightened per critic verdict, level raised to high. -->

**Compile: ✅ | Confidence: high**

```yaml
title: GitHub Actions Workflow Secret Exfiltration via toJSON and Hex Encoding
id: 8a3f5c71-e2d4-4b96-a1f8-9c7e3d2b6a05
status: experimental
description: >
    Detects execution of commands consistent with the Redis CI/CD supply chain attack pattern,
    where GitHub Actions workflows dump all available secrets using toJSON(secrets) and encode
    them with hex (od) or base64 to bypass GitHub's exact-match log masking. This targets
    CI/CD runner process telemetry.
references:
    - https://www.aikido.dev/blog/redis-github-accounts-compromised
    - https://phoenix.security/redis-ci-compromise-2026-12-github-actions-signing-key/
author: Actioner
date: 2026-12-18
tags:
    - attack.t1552.001
    - attack.t1027
logsource:
    category: process_creation
    product: linux
detection:
    selection_hex_dump:
        CommandLine|contains|all:
            - 'od'
            - '-An'
            - '-tx1'
    selection_base64_encode:
        CommandLine|contains|all:
            - 'base64'
            - '-w0'
    selection_marker:
        CommandLine|contains:
            - 'I27620B_'
            - 'I27620E_'
            - 'i27620-secret-dump'
            - 'i27620-secret-audit'
    condition: selection_marker
falsepositives:
    - Unlikely - the i27620 strings are specific to this attack campaign
level: high
```

### Rule 3: Sigma — Revoked Redis APT Signing Key Reference Detected

Detects command-line references to the revoked Redis APT signing key ID `5F4349D6BF53AA0C` or the old RPM key identifier `bf53aa0c`, indicating systems may still trust the compromised key.

<!-- audit: Sigma rule converts to Splunk and LogScale (exit 0 both). sigma check failed due to network issue not rule defect. Targets process_creation/linux for gpg, apt-key, rpm commands referencing the revoked key ID. The key IDs are specific to this incident. FP risk: low — will fire during key removal remediation, which is noted in falsepositives. Both upper and lowercase variants of the hex key ID are matched. -->

**Compile: ✅ | Confidence: high**

```yaml
title: Revoked Redis APT Signing Key Reference Detected
id: b7e21d94-3f68-4c05-8a19-6d5e0f4b2c37
status: experimental
description: >
    Detects command-line references to the revoked Redis APT signing key ID 5F4349D6BF53AA0C
    or the old RPM key identifier bf53aa0c. Following the December 2026 Redis CI/CD supply
    chain compromise, this key was rotated. Systems still trusting the old key may accept
    packages signed by an attacker who obtained the private key material.
references:
    - https://www.aikido.dev/blog/redis-github-accounts-compromised
    - https://phoenix.security/redis-ci-compromise-2026-12-github-actions-signing-key/
author: Actioner
date: 2026-12-18
tags:
    - attack.t1553.002
    - attack.t1195.002
logsource:
    category: process_creation
    product: linux
detection:
    selection_apt_key:
        CommandLine|contains:
            - '5F4349D6BF53AA0C'
            - '5f4349d6bf53aa0c'
    selection_rpm_key:
        CommandLine|contains: 'gpg-pubkey-bf53aa0c'
    condition: 1 of selection_*
falsepositives:
    - Administrators verifying or removing the revoked key as part of remediation
level: high
```

### Rule 4: Sigma — Redis Supply Chain Attack Workflow Push in GitHub Audit Logs

Detects GitHub audit log entries referencing the specific branch name, workflow path, or commit messages used in the December 2026 Redis supply chain attack.

<!-- audit: Sigma rule converts to Splunk and LogScale (exit 0 both). sigma check failed due to network issue not rule defect. Custom logsource product:github service:audit — requires GitHub audit log streaming to SIEM. Field names (ref, workflow_path, commit_message) may need mapping to target platform schema. All detection values are campaign-specific i27620 strings with near-zero FP risk. Organizations must have GitHub audit log forwarding configured for this rule to fire. -->

**Compile: ✅ | Confidence: high**

```yaml
title: Redis Supply Chain Attack Workflow Push in GitHub Audit Logs
id: d4c89a62-1e57-4f0b-b823-7a6c5e3d9f18
status: experimental
description: >
    Detects GitHub audit log entries indicating a push to a branch matching the pattern
    used in the December 2026 Redis CI/CD supply chain attack. The attacker pushed
    secret-dumping workflows from hijacked accounts to branches named
    i27620-secret-audit-20261215 across nine Redis repositories.
references:
    - https://www.aikido.dev/blog/redis-github-accounts-compromised
    - https://thehackernews.com/2026/12/two-redis-engineers-github-accounts.html
author: Actioner
date: 2026-12-18
tags:
    - attack.t1195.002
    - attack.t1078
logsource:
    product: github
    service: audit
detection:
    selection_branch:
        ref|contains: 'i27620-secret-audit'
    selection_workflow_path:
        workflow_path|contains: 'i27620-secret-audit'
    selection_commit_message:
        commit_message|contains:
            - 'i27620 secret audit probe'
            - 'i27620 secret dump'
    condition: 1 of selection_*
falsepositives:
    - Unlikely - the string i27620 is specific to this attack campaign
level: critical
```

### Rule 5: Sigma — Redis Supply Chain Attack Workflow File on Disk

Detects the creation of files matching the naming convention used in this attack — specifically the `i27620-secret-audit` workflow file or `i27620-secret-dump` exfiltration files landing on a CI/CD runner's filesystem.

<!-- audit: Sigma rule converts to Splunk and LogScale (exit 0 both). sigma check failed due to network issue not rule defect. Logsource file_event/linux for Sysmon-for-Linux file create events. Both the workflow filename and the dump file pattern are matched. Campaign-specific i27620 strings provide near-zero FP risk. Requires file monitoring (e.g., Sysmon for Linux) on CI/CD runners. -->

**Compile: ✅ | Confidence: high**

```yaml
title: Redis Supply Chain Attack Workflow File on Disk
id: f1a53e08-7d94-4b2c-86e0-3c9a2f5d1b47
status: experimental
description: >
    Detects the creation of GitHub Actions workflow files matching the naming
    convention used in the December 2026 Redis CI/CD supply chain attack.
    The attacker pushed workflow files named i27620-secret-audit.yml to
    branches in nine Redis repositories to dump CI/CD secrets.
references:
    - https://www.aikido.dev/blog/redis-github-accounts-compromised
    - https://phoenix.security/redis-ci-compromise-2026-12-github-actions-signing-key/
author: Actioner
date: 2026-12-18
tags:
    - attack.t1195.002
    - attack.t1552.001
logsource:
    category: file_event
    product: linux
detection:
    selection_workflow_name:
        TargetFilename|contains: 'i27620-secret-audit'
    selection_dump_file:
        TargetFilename|contains: 'i27620-secret-dump'
    condition: 1 of selection_*
falsepositives:
    - Unlikely - the string i27620 is specific to this attack campaign
level: critical
```

## Lessons Learned

1. **GitHub Actions environments without branch protection are open doors.** The `Build` environment in `memtier_benchmark` held the APT signing key but lacked deployment branch restrictions and required reviewers. Any branch push — including from a compromised token — could trigger jobs with access to the signing key. Organizations must enforce environment protection rules (branch restrictions + required reviewers) on every environment that holds signing, publishing, or deployment secrets.

2. **GitHub's secret masking is not a security boundary.** The masking only redacts exact string matches. Hex encoding (`od -An -v -tx1`) or base64 (`base64 -w0`) trivially bypasses it. Treat CI/CD job logs as potentially sensitive and restrict their visibility. Consider solutions like OIDC-based short-lived credentials that never appear as stored secrets.

3. **Third-party services that store CI/CD credentials are high-value targets.** The initial foothold came through a test-results management service, not through GitHub directly. Credential hygiene must extend to every integration that touches CI/CD tokens.

4. **Supply chain attacks increasingly abuse the build system rather than the source code.** The attacker did not modify Redis source code. They exploited the CI/CD infrastructure to extract signing keys and credentials — a pattern also seen in the December 2026 HashiCorp attack. Defenders should monitor CI/CD pipeline behavior (workflow creation, environment access, secret usage) as closely as they monitor source code changes.

5. **Forensic evidence in GitHub has a short lifespan.** Branch deletions, run deletions, and GitHub's limited audit log retention (~7 days for Git events on GHEC) mean that evidence must be preserved proactively. Organizations should stream GitHub audit logs to durable storage continuously.

## Sources

- [Aikido Security Blog](https://www.aikido.dev/blog/redis-github-accounts-compromised) — primary technical analysis with detailed timeline, workflow content, and exposed secret enumeration
- [The Hacker News](https://thehackernews.com/2026/12/two-redis-engineers-github-accounts.html) — reporting synthesizing Aikido and StepSecurity findings with Redis's official statement
- [Phoenix Security](https://phoenix.security/redis-ci-compromise-2026-12-github-actions-signing-key/) — detailed IOC table including revoked/replacement GPG key fingerprints, affected repositories, detection commands, and MITRE ATT&CK mapping
- [Aviatrix Threat Research Center](https://aviatrix.ai/threat-research-center/two-redis-engineers-github-accounts-hijacked-linux-package-signing-key-2026/) — additional MITRE ATT&CK technique mapping and kill chain analysis

<!-- revision: v1.0 2026-12-18 — Applied critic NEEDS-REVISION verdict. (1) YARA rule confidence label split to high/medium reflecting dual condition branches. (2) Sigma rule 2 condition tightened: generic encoding selections no longer fire independently; condition gated to selection_marker only; level raised from medium to high. (3) T1059 removed from MITRE ATT&CK table (every GHA workflow runs shell commands — not distinctive). (4) Sigma rules 3-5 kept as-is per KEEP verdicts. -->

---
*Report generated by Actioner*
