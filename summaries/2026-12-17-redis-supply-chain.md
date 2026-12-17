# Technical Analysis Report: Redis CI/CD Supply Chain Compromise (December 2026)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-17
Version: 1.0

## Executive Summary

On December 16, 2026, Aikido disclosed that two Redis engineer GitHub accounts were compromised and used to push malicious GitHub Actions workflows to nine Redis repositories, including RediSearch, RedisJSON, and RedisTimeSeries. The malicious workflows were designed to exfiltrate CI/CD secrets including AWS keys, GitHub App private keys, a crates.io publishing token for the jsonpath_rs crate, and OpenAI/Claude Code API tokens. Redis responded by revoking tokens, disabling GitHub Actions across 208 repositories, replacing three GitHub App keys, and migrating package signing to AWS KMS. No tampered release artifact has been confirmed, though Terraform provider v2.21.0, published during the compromise window, is still being verified.

## Background: Redis CI/CD Infrastructure

Redis maintains an extensive open-source ecosystem across hundreds of GitHub repositories. The Redis Stack components (RediSearch, RedisJSON, RedisTimeSeries, etc.) use GitHub Actions for CI/CD, automated testing, and package publishing. The CI/CD infrastructure holds secrets for AWS deployment, GitHub automation, crate publishing, and third-party API access. Compromise of engineer accounts with write access to these repositories enables injection of malicious workflows that execute with access to repository-level secrets.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-13–14 | Attacker gains initial access to two Redis engineer GitHub accounts |
| 2026-12-14 | First malicious GitHub Actions workflows pushed to Redis repositories |
| 2026-12-14–16 | Second account creates and deletes branches in Redis Cloud Terraform provider repo |
| 2026-12-16 | Aikido discovers malicious workflows; notifies Redis |
| 2026-12-16 | Redis begins incident response: revokes tokens, disables Actions across 208 repos |
| 2026-12-17 | Investigation ongoing; Terraform provider v2.21.0 under verification |

## Root Cause: Compromised Engineer GitHub Accounts

Two Redis engineer GitHub accounts with write access to multiple repositories were compromised. The initial access method has not been publicly disclosed — possibilities include credential theft, session hijacking, or phishing. One account pushed malicious workflow files; the second created and deleted branches without pushing the malicious workflow, suggesting different operational roles or a testing phase.

## Technical Analysis of the Malicious Payload

### 1. Malicious Workflow Injection

The attacker pushed modified `.github/workflows/*.yml` files to nine repositories. The workflows were designed to:
- Trigger on common CI events (push, pull_request)
- Access repository-level secrets via `${{ secrets.* }}` expressions
- Exfiltrate secrets to attacker-controlled infrastructure

### 2. Targeted Secrets

| Secret Type | Repositories | Risk |
|-------------|-------------|------|
| AWS access and EC2 keys | Multiple Redis Stack repos | Cloud infrastructure compromise |
| GitHub App private keys (3) | Organization-level | Org-wide repository access |
| crates.io publishing token | jsonpath_rs | Rust ecosystem supply chain |
| OpenAI API token | CI/ML pipelines | API abuse, cost |
| Claude Code API token | CI pipelines | API abuse, cost |

### 3. Branch Manipulation

The second compromised account created and deleted branches in the Redis Cloud Terraform provider repository without pushing the malicious workflow. This may indicate:
- Reconnaissance of repository permissions
- Attempted injection that was aborted
- Testing branch creation capabilities for future use

### 4. Anti-Forensics / Evasion Techniques

- Branch creation and deletion to hide activity traces
- No confirmed completed workflow runs in public GitHub records (though Aikido assesses runs likely occurred)

## Indicators of Compromise (IOCs)

> **Defanging Convention:** URLs use `hxxps://`, domains use `[.]`.

### Targeted Repositories

| Repository | Malicious Workflow Pushed |
|-----------|-------------------------|
| RediSearch | Yes |
| RedisJSON | Yes |
| RedisTimeSeries | Yes |
| redis-stack (and 6 others) | Yes |
| Redis Cloud Terraform provider | Branches created/deleted only |

### Behavioral

- Unexpected modifications to `.github/workflows/` files in Redis repositories
- GitHub Actions workflow runs accessing secrets and making outbound network calls
- Branch creation/deletion patterns inconsistent with normal development activity
- Workflow YAML files containing `${{ secrets.* }}` expressions alongside curl/wget/base64 commands

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Injection of malicious CI/CD workflows |
| T1552.001 | Unsecured Credentials: Credentials in Files | Exfiltration of CI/CD secrets from GitHub Actions |
| T1078.004 | Valid Accounts: Cloud Accounts | Compromised engineer GitHub accounts |
| T1059.004 | Unix Shell | Malicious commands in GitHub Actions workflows |

## Impact Assessment

The compromise exposed secrets for AWS infrastructure, GitHub organization automation, and package publishing. While no tampered release has been confirmed, the window of exposure includes at least one published artifact (Terraform provider v2.21.0) that is still being verified. Organizations using Redis Stack packages published during December 13-16, 2026 should verify package integrity. The crates.io token exposure affects the jsonpath_rs crate ecosystem.

## Detection & Remediation

### Immediate Detection

```bash
# Check for unexpected workflow modifications in Redis forks/dependencies
git log --all --diff-filter=M -- '.github/workflows/*.yml' --since="2026-12-13"

# Verify Redis package signatures (after Redis completes KMS migration)
# Check npm, PyPI, crates.io packages for versions published Dec 13-16
```

### Remediation

1. **Verify packages**: Check if any Redis Stack packages installed were published during December 13-16, 2026.
2. **Rotate credentials**: If using jsonpath_rs or Redis Terraform provider, rotate associated credentials.
3. **Audit CI/CD**: Review GitHub Actions workflows for unexpected modifications, especially in forked Redis repositories.
4. **Pin dependencies**: Pin Redis dependencies to verified versions predating December 13.

### Long-Term Hardening

- Enforce branch protection rules requiring PR review for workflow changes
- Implement GitHub OIDC-based secret access instead of long-lived tokens
- Use Sigstore/cosign for package signing verification
- Monitor GitHub audit logs for unexpected workflow modifications

## Detection Rules

Sigma rule detects malicious workflow injection patterns in GitHub audit logs. YARA rule identifies suspicious workflow YAML files on disk. No Snort/Suricata rules — this is a CI/CD-level attack without network indicators detectable at the wire level.

### Sigma: Redis CI/CD Malicious Workflow Injection
Detects GitHub Actions workflow creation events in Redis-related repositories or workflows referencing secret exfiltration patterns.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma convert splunk 0, log_scale 0. github/audit logsource. Medium confidence: legitimate workflow updates to Redis repos exist. -->
```yaml
title: Redis CI/CD Supply Chain - Malicious GitHub Actions Workflow Injection
id: 9f1a3b56-e2d4-4c87-a0f1-b8c5d7e94a32
status: experimental
description: Detects GitHub Actions workflow modifications in Redis-related repositories that attempt to exfiltrate CI/CD secrets, consistent with the December 2026 Redis supply chain compromise.
references:
    - https://www.aikido.dev/blog/redis-github-accounts-compromised
    - https://cyberpress.org/redis-github-accounts/
author: Actioner
date: 2026/12/17
tags:
    - attack.t1195.002
    - attack.t1552.001
logsource:
    product: github
    service: audit
detection:
    selection_workflow_push:
        action: 'workflows.created_workflow_run'
    selection_repo:
        repo|contains:
            - 'RediSearch'
            - 'RedisJSON'
            - 'RedisTimeSeries'
            - 'redis-stack'
    selection_secrets:
        workflow_run.head_branch|contains:
            - 'env'
            - 'secret'
    condition: selection_workflow_push and (selection_repo or selection_secrets)
falsepositives:
    - Legitimate CI workflow updates to Redis repositories
level: high
```

### Snort: N/A
No network-level indicators — this is a CI/CD pipeline attack executed through GitHub Actions.

### Suricata: N/A
No network-level indicators — this is a CI/CD pipeline attack executed through GitHub Actions.

### YARA: Redis Supply Chain Malicious Workflow
Detects GitHub Actions workflow YAML files combining secret access expressions with exfiltration commands and targeting cloud/API credentials.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: yarac exit 0. filesize < 100KB + on: + jobs: + ${{ secrets. + exfil command + target credential. Medium confidence: legitimate workflows may contain similar patterns. -->
```yara
rule Redis_SupplyChain_Malicious_Workflow_2026
{
    meta:
        description = "Detects malicious GitHub Actions workflow YAML files used in the December 2026 Redis CI/CD supply chain attack to exfiltrate secrets"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://www.aikido.dev/blog/redis-github-accounts-compromised"

    strings:
        $wf_header = "on:" ascii
        $wf_jobs = "jobs:" ascii
        $secret_env = "${{ secrets." ascii
        $exfil1 = "curl" ascii
        $exfil2 = "wget" ascii
        $exfil3 = "base64" ascii
        $target1 = "AWS_ACCESS_KEY" ascii nocase
        $target2 = "GITHUB_TOKEN" ascii
        $target3 = "CRATES_IO" ascii nocase
        $target4 = "OPENAI" ascii nocase

    condition:
        filesize < 100KB and $wf_header and $wf_jobs and $secret_env and 1 of ($exfil*) and 1 of ($target*)
}
```

## Lessons Learned

This incident demonstrates the CI/CD supply chain risk of long-lived credentials in GitHub repositories. Two compromised engineer accounts exposed secrets spanning AWS, GitHub, crates.io, and API services. The rapid response — disabling Actions across 208 repositories and migrating to KMS-based signing — is a model for incident containment, but the exposure window still includes potentially compromised artifacts. Organizations should implement GitHub OIDC, enforce workflow change reviews, and monitor audit logs for unauthorized CI/CD modifications.

## Sources

- [Aikido Blog](https://www.aikido.dev/blog/redis-github-accounts-compromised) — Primary disclosure and technical analysis
- [CyberPress](https://cyberpress.org/redis-github-accounts/) — Timeline and impact assessment
- [Cryptika](https://www.cryptika.com/hackers-compromise-two-redis-github-accounts-to-target-ci-cd-secrets-across-nine-repositories/) — Detailed secret exposure enumeration
- [Mallory AI](https://mallory.ai/stories/01a27d3d-efed-73d6-9278-16508aebc8e9) — StepSecurity-linked timeline reconstruction
- [ThreadLinqs TL-2026-8562](https://intel.threadlinqs.com/threat/TL-2026-8562) — Threat intelligence tracking

---
*Report generated by Actioner*
