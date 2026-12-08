# Technical Analysis Report: HashiCorp GitHub Supply Chain Attack (2026-12-08)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-08
Version: 1.0 (FINAL)

## Executive Summary

On December 5, 2026, attackers compromised two HashiCorp bot accounts (`hc-github-team-secure-vault-core` and `hashibot-web`) and used them to push malicious GitHub Actions workflows to 12 repositories, including Vault, Packer, and the Terraform providers for AWS, Google Cloud, and Azure. The workflows were designed to steal CI/CD secrets, cloud identity tokens, and release-signing credentials. The attackers bypassed GitHub's secret masking by encoding exfiltrated data in Base64 or hexadecimal and writing it to public job logs and downloadable workflow artifacts. Stolen credentials include production and staging release-signing keys (Signore), Artifactory tokens, Terraform Registry sync tokens, and cloud provider credentials. No malicious releases have been observed as of this writing, but the exposure of signing credentials poses a significant supply chain risk. HashiCorp published security bulletin HCSEC-2026-64 on December 7. Users are advised to pin current versions and pause automated upgrades until credential rotation is confirmed.

## Background: HashiCorp CI/CD Infrastructure

HashiCorp produces widely-used infrastructure automation tools including Terraform, Vault, Consul, and Packer. The company (acquired by IBM) uses GitHub for source hosting and GitHub Actions for CI/CD, including automated testing, signing, and release publication. Bot accounts (`hc-github-team-secure-vault-core` and `hashibot-web`) were used for automated operations across repositories. The compromise of these bot accounts gave attackers the ability to push branches and trigger workflows with access to repository secrets, making this a high-impact supply chain attack targeting the build and release pipeline of infrastructure used by an estimated 85% of Fortune 500 companies.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-05 ~13:59 | `hc-github-team-secure-vault-core` pushes branch `probe-6223-vault-31` to `hashicorp/vault`; workflow reads 8 repository secrets and POSTs them to an `lhr[.]life` tunnel |
| 2026-12-05 ~14:00–17:00 | Same account pushes `probe-<id>-*` branches to `consul`, `hcp`, `enos`, `go-discover`, and the AWS, Google, Google Beta, Azure, and HCP Terraform providers |
| 2026-12-05 ~14:21 | `hashibot-web` creates empty `probe-6518-*` branches in `vault` and `consul` |
| 2026-12-05 14:37:29 | Actor tests webhook deployment from `82.47.0[.]124` (RedSwitches VPS) using `curl/8.18.0` |
| 2026-12-05 ~14:00–17:00 | Pull requests opened with malicious Go test files (`zz_probe_6404_test.go`, `zz_probe_6582_test.go`) to trigger test jobs; all closed within minutes |
| 2026-12-05 after 18:47 | `hashibot-web` modifies `dev-portal`, runs preview-URL workflow, pushes `packer` workflow that prints AWS test credentials |
| 2026-12-05 ~20:00 | Attack runs conclude after approximately 6 hours; branches deleted |
| 2026-12-07 | HashiCorp publishes security bulletin HCSEC-2026-64 |
| 2026-12-08 | Aikido Security, StepSecurity, and SafeDep publish independent analyses |

## Root Cause: Compromised Bot Account Credentials

The initial access vector was the compromise of two GitHub bot accounts: `hc-github-team-secure-vault-core` and `hashibot-web`. The exact method of compromise is unconfirmed as of publication. Aviatrix theorizes theft of personal access tokens or OAuth credentials, but this remains speculation. The bot accounts had push access to multiple HashiCorp repositories, allowing the attacker to create branches and trigger workflows without code review. `hashibot-web` was created in 2020 and had broad access across the organization.

## Technical Analysis of the Malicious Payload

### 1. Malicious Branch Push and Workflow Injection

The attacker pushed branches with names matching the pattern `probe-[0-9]{4}-*` (e.g., `probe-6223-vault-31`) to 12 repositories. These branches contained GitHub Actions workflow files designed to look routine, using display names like `docs-check`, `docs-link-check`, `probe6404`, `t1`-`t5`, `p7128`, and `ci-exfil-17396`. The workflow files were placed in `.github/workflows/` with names like `zz-probe-6404.yml`, `zz-probe-6518.yml`, `zz-selfhost-6726.yml`, and `ci-exfil-17396.yml`.

### 2. Secret Collection and Exfiltration

The malicious workflows employed multiple credential-harvesting techniques:

- **Bulk secret serialization:** Most payloads used `toJSON(secrets)` to serialize all repository secrets, along with `github.token` and the full runner environment.
- **OIDC token harvesting:** Requested GitHub OIDC tokens for multiple audiences: `sts.amazonaws.com`, `api://AzureADTokenExchange`, a GCP workload identity pool, and `ci-vault.hashicorp.services`.
- **Vault login attempts:** Two variants attempted `auth/github-jwt/login` against HashiCorp's CI Vault to read KV and cloud/database/SSH secrets (these failed for GitHub-hosted runners).
- **Role assumption:** The `enos` variant attempted `AssumeRoleWithWebIdentity` against six audiences and four role names (rejected by AWS STS).
- **Go test file payloads:** Malicious Go test files (`zz_probe_6404_test.go`, `zz_probe_6582_test.go`) were submitted via PRs to trigger test jobs, collecting the CI environment on execution.

### 3. Exfiltration Channels and Encoding

The attacker used multiple exfiltration methods:

- **HTTP POST** to `32.197.127[.]15` on ports 8443 and 18739
- **lhr[.]life tunnels:** `7feffc3d6d4b50.app[.]lhr[.]life` and `196135808be492.app[.]lhr[.]life`
- **webhook[.]site endpoints:** UUIDs `b003ebe2-4161-4934-b29d-87c2d832cc20`, `88fb5a7f-e8b2-4ed6-8a06-7697880de032`, `c77b265c-4882-43f1-ac7e-46329ec6b1a2`, `2468c25b-f7a5-4e50-bd26-cd0bae4e44e8`
- **Workflow artifacts** with one-day retention, downloadable by anyone with run-read access
- **Public job logs** with encoded values to bypass GitHub secret masking:
  - Azure certificate/password written **Base64-encoded** in `azurerm` test output
  - AWS keys written **hex-encoded** in `packer` workflow output
  - HCP Vault OIDC token readable in `terraform-provider-aws` logs

The dev-portal payload sent data in six HTTP POST chunks to webhook[.]site, each returning HTTP 200. The `next.config.ts` modification sent secret-like variables to webhook[.]site during Vercel builds.

### 4. Adaptive Evasion

StepSecurity observed six technique changes in roughly 80 minutes, demonstrating the attacker's adaptiveness. GitHub flagged and held several runs with the most obvious secret-stealing patterns, but the attacker adapted within approximately two minutes of each block. Branches were deleted within minutes, and three pull requests were closed unmerged.

### 5. Anti-Forensics

- Branches were deleted within minutes of workflow execution
- Workflow artifacts had one-day retention (now expired)
- GitHub does not log who downloaded artifacts, so misuse cannot be confirmed or ruled out
- Affected workflow run pages now return 404 on the web (though some were still served via API at time of analysis)

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

### GitHub Artifacts

| Indicator | Type | Description |
|-----------|------|-------------|
| `hc-github-team-secure-vault-core` | Account | Compromised bot account; primary attacker identity |
| `hashibot-web` | Account | Compromised bot account; secondary attacker identity |
| `Vault Automation <github-team-secure-vault-core[at]ibm[.]com>` | Commit author | Unsigned commit author used by attacker |
| `62622282+hashibot-web[at]users[.]noreply[.]github[.]com` | Commit author | Unsigned commit author |
| `hashicorp/dev-portal@adc59fe` | Commit | Malicious commit to dev-portal |
| `hashicorp/dev-portal@f6f7557` | Commit | Malicious commit to dev-portal |

### Branch and File Patterns

| Pattern | Type | Description |
|---------|------|-------------|
| `probe-[0-9]{4}-*` | Branch name | Primary attack branch naming convention |
| `ci/preview-env-*` | Branch name | Dev-portal attack branches |
| `ci/envprobe-*` | Branch name | Dev-portal attack branches |
| `ci/awsex-*` | Branch name | AWS exfiltration branches |
| `.github/workflows/zz-probe-*.yml` | Workflow file | Malicious workflow files |
| `zz-6223-check.yml` | Workflow file | Malicious workflow |
| `zz-*-6726.yml` | Workflow file | Malicious workflow pattern |
| `ci-exfil-17396.yml` | Workflow file | Exfiltration workflow |
| `zz_probe_6404_test.go` | Go test file | Malicious test payload |
| `zz_probe_6582_test.go` | Go test file | Malicious test payload |
| `PROBE6404B` | Log marker | Attacker-placed log marker string |

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | `32.197.127[.]15` | Exfiltration endpoint (ports 8443, 18739) |
| IP | `82.47.0[.]124` | Webhook test origin (RedSwitches VPS) |
| Domain | `app[.]lhr[.]life` | Tunnel service used for exfiltration |
| URL | `7feffc3d6d4b50.app[.]lhr[.]life` | Specific lhr[.]life tunnel instance |
| URL | `196135808be492.app[.]lhr[.]life` | Specific lhr[.]life tunnel instance |
| Domain | `webhook[.]site` | Exfiltration via webhook service |
| Domain | `dev-portal-cx71chbzt-hashicorp[.]vercel[.]app` | Vercel preview deployment |
| Domain | `dev-portal-git-ci-envprobe-2f9c1-hashicorp[.]vercel[.]app` | Vercel preview deployment |

### File Hashes (SHA-256)

> **Note:** Only truncated SHA-256 hashes were available from public sources at time of publication. Full hashes should be obtained from HashiCorp's HCSEC-2026-64 bulletin or GitHub's incident response data before using these for detection.

| File | Hash (truncated) | Description |
|------|-------------------|-------------|
| `zz-probe-6404.yml` | `b591500b...78c9e6` | Malicious workflow file |
| `zz-probe-6518.yml` | `c2948afb...35a3` | Malicious workflow file |
| `zz-probe-6518gh.yml` | `3cf8fcbb...c5fb` | Malicious workflow file |
| `zz-probe-6858.yml` | `03ad5657...c4c5` | Malicious workflow file |
| `zz-selfhost-6726.yml` | `9b5f9250...cec3` | Malicious workflow file |

### Stolen Credentials

| Credential | Type | Context |
|------------|------|---------|
| `HC_RELEASES_KEY_PROD` | Signing key | Production release-signing credential |
| `HC_RELEASES_KEY_STAGING` | Signing key | Staging release-signing credential |
| `SIGNORE_CLIENT_ID` | Service credential | Signore signing service client ID |
| `SIGNORE_CLIENT_SECRET` | Service credential | Signore signing service client secret |
| `HASHI_SIGNORE_GITHUB_TOKEN` | Token | Signore GitHub integration token |
| `HASHI_RELEASES_GITHUB_TOKEN` | Token | Release publishing GitHub token |
| `ELEVATED_GITHUB_TOKEN` | Token | Elevated privilege GitHub token |
| Terraform Registry sync token | Token | Registry provider synchronization |
| Artifactory credentials (3) | Tokens | Build artifact repository access |
| Vercel API token + team ID | Token | Dev-portal deployment access |
| Azure SP certificate + password | Credential | Azure CI cloud access |
| AWS CI access keys | Credential | AWS CI cloud access |
| CloudIDP preview deployment key | Private key | Preview environment signing |

### Behavioral

- Push-triggered branch workflows scoped to `probe-*` branch patterns
- Workflow display names chosen to look routine: `docs-check`, `docs-link-check`
- `toJSON(secrets)` serialization of entire secrets context
- Encoding of secret values as Base64 or hex to bypass GitHub masking
- OIDC token requests for multiple cloud providers in a single job
- Rapid technique adaptation within ~2 minutes of defensive blocks

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Malicious CI/CD workflows injected into 12 HashiCorp repos via compromised bot accounts |
| T1078 | Valid Accounts | Compromised bot accounts (GitHub service accounts) used for legitimate-appearing pushes |
| T1552.001 | Unsecured Credentials: Credentials In Files | Workflow secrets, tokens, and signing keys harvested from CI environment |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Malicious shell commands in GitHub Actions workflow steps |
| T1027 | Obfuscated Files or Information | Base64 and hex encoding of exfiltrated secrets to bypass masking |
| T1567 | Exfiltration Over Web Service | Exfiltration to lhr[.]life tunnels, webhook[.]site, and direct IP endpoints |
| T1553.002 | Subvert Trust Controls: Code Signing | Release-signing credentials stolen, potentially enabling tampered signed releases |

## Impact Assessment

**Breadth:** HashiCorp's tools (Terraform, Vault, Consul, Packer) are used by an estimated 85% of Fortune 500 companies and are foundational infrastructure for cloud deployments. Twelve repositories were directly targeted.

**Depth:** Production and staging release-signing credentials, registry sync tokens, and cloud provider credentials were confirmed exfiltrated from at least six repositories. The stolen signing keys could theoretically be used to produce malicious releases that pass signature verification.

**Stealth:** The attacker adapted rapidly (six technique changes in 80 minutes), used legitimate-looking workflow names, deleted branches within minutes, and leveraged encoding to bypass automated secret masking. GitHub artifact expiration and lack of download logging further limit forensic visibility.

**Current status:** No evidence of malicious releases as of December 8, 2026. HashiCorp has restricted new releases. No code was merged to default or release branches.

## Detection & Remediation

### Immediate Detection

**For organizations using HashiCorp software:**

```bash
# Check for unexpected version changes in Terraform lock files
git log --all -p -- .terraform.lock.hcl

# Verify current Terraform provider checksums against known-good
terraform providers lock -platform=linux_amd64

# Search GitHub audit logs for access from attacker IPs
# (requires GitHub Enterprise or organization audit log access)
# Look for: 32.197.127.15, 82.47.0.124

# Check DNS logs for lhr.life or webhook.site from CI runners
grep -E '(lhr\.life|webhook\.site)' /var/log/dns*.log
```

**For organizations running GitHub Actions CI/CD:**

```bash
# Audit workflow files for secret serialization patterns
grep -rl 'toJSON(secrets)' .github/workflows/

# Check for probe-pattern branches
git branch -r | grep -E 'probe-[0-9]{4}-'

# Audit workflow files for suspicious encoding patterns
grep -rE '(base64|xxd|printf.*%x).*secret' .github/workflows/
```

### Remediation

1. **Pin HashiCorp software versions immediately.** Do not upgrade until HashiCorp confirms credential rotation is complete.
2. **Commit `.terraform.lock.hcl`** to your repos if not already tracked; this pins the checksums of the providers you trust.
3. **Verify new releases** when upgrades resume: check tags, changelogs, and announcements through official HashiCorp channels before installing.
4. **Review GitHub audit logs** for the attacker IOCs listed above (IPs, domains, bot account names).
5. **Monitor for unexpected workflow_dispatch or push events** from bot or service accounts.

### Long-Term Hardening

- **Restrict bot account permissions** to the minimum required; apply branch protection rules that require human approval even for bot pushes.
- **Enable GitHub branch protection rules** requiring PR review before workflow execution on non-default branches.
- **Implement workflow-level secret scoping** (GitHub Environments) to limit which secrets are available to which workflows.
- **Monitor for `toJSON(secrets)` and similar bulk-secret serialization** in workflow files via pre-commit hooks or repository scanning.
- **Enable GitHub's secret scanning push protection** to block pushes containing known secret patterns.
- **Require signed commits** for bot accounts and enforce commit signing verification.
- **Audit artifact downloads** and set minimum retention periods; consider artifact access controls.

## Detection Rules

> **IOC defanging note:** IOCs in detection rule code blocks are not defanged, as defanging would break rule syntax. Defanged notation is used in the report prose above.

<!-- revision: v1.0 FINAL — applied critic verdict: rule 2 reframed (file_event->github audit log), rule 3 selection_printf_hex fixed (added secrets co-occurrence), rule 4 DROPPED (dead filter + infeasible multi-provider logic), added snort IP rule (sid:2100103), fixed MITRE T1078.004->T1078, T1537->T1567, noted partial hashes, added defanging note, added HCSEC link note. -->

These detections target the specific indicators and techniques from the HashiCorp GitHub supply chain attack: probe-pattern branch names, malicious workflow file names, workflow modification events, encoding bypass of secret masking, and network exfiltration endpoints. Sigma rules are PoC/advisory-specific altitude; network rules key on confirmed IOCs. All surviving Sigma rules convert cleanly to Splunk and CrowdStrike LogScale. One Sigma rule (OIDC multi-provider) was dropped due to an unfixable logic bug.

### Sigma: Suspicious GitHub Actions Workflow on Probe Branch Pattern
Detects workflow runs from branches matching the `probe-[0-9]{4}-*` pattern used by the attacker to inject malicious CI/CD workflows. Requires `logsource: product: github` deployer mapping.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: splunk convert exit 0; log_scale convert exit 0. Branch pattern is attack-specific and unlikely in legitimate use. logsource product: github needs deployer-side pipeline mapping to the GitHub audit log schema. -->
```yaml
title: Suspicious GitHub Actions Workflow on Probe Branch Pattern
id: 7a3e1f82-d4c9-4b17-a6e0-9c8d2b5f1e34
status: experimental
description: >
    Detects GitHub Actions workflow runs triggered from branches matching the
    probe-[0-9]{4}-* naming pattern used in the HashiCorp GitHub supply chain
    attack of December 2026, where attackers pushed malicious workflows to
    steal CI/CD secrets.
references:
    - https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
    - https://www.scworld.com/brief/hashicorp-bot-accounts-compromised-in-credential-theft-incident
author: Actioner
date: 2026/12/08
tags:
    - attack.t1195.002
    - attack.t1552.001
logsource:
    category: application
    product: github
detection:
    selection_branch:
        action: workflow_run
        head_branch|re: '^probe-[0-9]{4}-.*'
    condition: selection_branch
falsepositives:
    - Internal automation using a similar branch naming convention
level: high
```

### Sigma: GitHub Actions Workflow Modification with Secrets Serialization Pattern
Detects push events modifying workflow files in `.github/workflows/`, the injection vector used in this attack. Requires `logsource: product: github` deployer mapping.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: splunk convert exit 0; log_scale convert exit 0. REVISION: original rule used file_event logsource with keywords free-text search for toJSON(secrets) — file_event (Sysmon EID 11) records file metadata, NOT content, so the keyword would never match. Reframed as GitHub audit-log push-event rule keyed on workflow path modification. toJSON(secrets) content detection requires a custom pre-commit hook or code-scanning integration, not a Sigma rule. -->
```yaml
title: GitHub Actions Workflow Modification with Secrets Serialization Pattern
id: 2b8f4e91-c3a7-4d56-be19-7f1a0e6d3c28
status: experimental
description: >
    Detects push events modifying GitHub Actions workflow files in the
    .github/workflows/ directory, a pattern observed in the HashiCorp supply
    chain attack where attackers pushed workflow files containing
    toJSON(secrets) to serialize all repository secrets for exfiltration.
references:
    - https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
    - https://www.scworld.com/brief/hashicorp-bot-accounts-compromised-in-credential-theft-incident
author: Actioner
date: 2026/12/08
tags:
    - attack.t1552.001
    - attack.t1059.004
logsource:
    category: application
    product: github
detection:
    selection:
        action: push
        file|contains: '.github/workflows/'
    condition: selection
falsepositives:
    - Legitimate workflow modifications by repository maintainers
level: medium
```

### Sigma: GitHub Actions Log Output with Base64 or Hex Encoded Secrets
Detects workflow steps that encode secrets using base64/hex before writing to logs, the technique used to bypass GitHub secret masking. Deploy on CI runner hosts.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: splunk convert exit 0; log_scale convert exit 0. REVISION: original selection_printf_hex required only printf+%x without secrets co-occurrence — fired on any hex-formatting command. Fixed: added 'secrets' to selection_printf_hex. Renamed selection_hex to selection_hex_xxd for clarity. -->
```yaml
title: GitHub Actions Log Output with Base64 or Hex Encoded Secrets
id: 5d2c8a73-f1e6-4b90-9d47-3e6a0c1f8b52
status: experimental
description: >
    Detects GitHub Actions workflow steps that encode environment variables or
    secrets using base64 or hex encoding before writing to logs, a technique
    used in the HashiCorp supply chain attack to bypass GitHub secret masking.
references:
    - https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
    - https://www.scworld.com/brief/hashicorp-bot-accounts-compromised-in-credential-theft-incident
author: Actioner
date: 2026/12/08
tags:
    - attack.t1027
    - attack.t1552.001
logsource:
    category: process_creation
    product: linux
detection:
    selection_base64:
        CommandLine|contains|all:
            - 'base64'
            - 'secrets'
    selection_hex_xxd:
        CommandLine|contains|all:
            - 'xxd'
            - 'secrets'
    selection_printf_hex:
        CommandLine|contains|all:
            - 'printf'
            - '%x'
            - 'secrets'
    condition: 1 of selection_*
falsepositives:
    - Legitimate build scripts encoding configuration values
level: medium
```

### Sigma: GitHub Actions OIDC Token Request for Multiple Cloud Providers — DROPPED
<!-- revision: DROPPED. filter_single was dead code (defined but never referenced in condition). Rule fired on ANY OIDC token request, not multi-provider. Enforcing "multiple providers in one job" is infeasible in a single Sigma rule without correlation. The current form was both buggy and misleadingly named. -->
**Dropped:** The original rule had a logic bug (`filter_single` defined but never referenced in `condition`) causing it to fire on every legitimate OIDC workflow. Enforcing "multiple cloud providers in one job" is infeasible in a single Sigma rule without correlation support. OIDC token requests are covered as a behavioral indicator in the report's IOC table.

### Sigma: HashiCorp Supply Chain Attack Malicious Workflow File Names
Detects creation of workflow files matching the `zz-probe-*`, `zz-selfhost-*`, and `ci-exfil-*` naming patterns specific to this attack.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: splunk convert exit 0; log_scale convert exit 0. File name patterns are unique to this attack; false positive risk is negligible. -->
```yaml
title: HashiCorp Supply Chain Attack Malicious Workflow File Names
id: 1f7a3b94-e5d2-48c6-a013-8b9c4d6e2f70
status: experimental
description: >
    Detects creation of GitHub Actions workflow files matching patterns used
    in the December 2026 HashiCorp supply chain attack, including zz-probe-*,
    zz-selfhost-*, and ci-exfil-* naming patterns. These workflow names were
    specifically chosen by the attacker to blend in with legitimate CI
    workflows.
references:
    - https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
    - https://www.scworld.com/brief/hashicorp-bot-accounts-compromised-in-credential-theft-incident
author: Actioner
date: 2026/12/08
tags:
    - attack.t1195.002
    - attack.t1059.004
logsource:
    category: file_event
detection:
    selection_probe:
        TargetFilename|contains: '.github/workflows/'
        TargetFilename|re: 'zz-probe-[0-9]+\.yml$'
    selection_selfhost:
        TargetFilename|contains: '.github/workflows/'
        TargetFilename|re: 'zz-selfhost-[0-9]+\.yml$'
    selection_exfil:
        TargetFilename|contains: '.github/workflows/'
        TargetFilename|re: 'ci-exfil-[0-9]+\.yml$'
    condition: 1 of selection_*
falsepositives:
    - Unlikely; these file naming patterns are specific to this attack
level: critical
```

### Suricata: HashiCorp Supply Chain Network Exfiltration
Detects HTTP traffic to the confirmed exfiltration infrastructure: `lhr[.]life` tunnels, `webhook[.]site` POSTs, and direct IP contact to `32.197.127[.]15` and `82.47.0[.]124`. Scope `$HOME_NET` to CI runner ranges to reduce `lhr[.]life` FPs.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0. All three rules validated against suricata 7.0.3. IOC-based rules keyed on confirmed attacker infrastructure. lhr.life is a tunnel service also used legitimately — scope $HOME_NET to CI runner IP ranges to minimize FPs. -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - HashiCorp Supply Chain Exfil to lhr.life Tunnel"; flow:established,to_server; http.host; content:"lhr.life"; endswith; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; metadata:author Actioner, created_at 2026-12-08; sid:2200101; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - HashiCorp Supply Chain Exfil to webhook.site"; flow:established,to_server; http.host; content:"webhook.site"; http.method; content:"POST"; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; metadata:author Actioner, created_at 2026-12-08; sid:2200102; rev:1;)

alert http $HOME_NET any -> [32.197.127.15,82.47.0.124] any (msg:"Actioner - HashiCorp Supply Chain C2 IP Contact"; flow:established,to_server; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; metadata:author Actioner, created_at 2026-12-08; sid:2200103; rev:1;)
```

### Snort: HashiCorp Supply Chain Network Exfiltration
Detects HTTP traffic to `lhr[.]life` tunnels, `webhook[.]site`, and confirmed attacker IPs used for credential exfiltration.
**Status:** compile ⚠️ uncompiled (structural check only) · confidence: high
<!-- audit: snort not installed in environment; structural check only. Rules follow standard Snort 3 syntax with http_header sticky buffer and fast_pattern. REVISION: added IP-based rule (sid:2100103) to match Suricata sid:2200103 parity, per critic. -->
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"ACTIONER HashiCorp Supply Chain Exfil to lhr.life Tunnel"; flow:established,to_server; content:"lhr.life"; http_header; fast_pattern; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; sid:2100101; rev:1;)

alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"ACTIONER HashiCorp Supply Chain Exfil via webhook.site POST"; flow:established,to_server; content:"POST"; http_method; content:"webhook.site"; http_header; fast_pattern; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; sid:2100102; rev:1;)

alert tcp $HOME_NET any -> [32.197.127.15,82.47.0.124] $HTTP_PORTS (msg:"ACTIONER HashiCorp Supply Chain C2 IP Contact"; flow:established,to_server; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; sid:2100103; rev:1;)
```

### YARA: HashiCorp Supply Chain Malicious Go Test File
Detects malicious Go test files matching patterns from the attack: `zz_probe_*` naming, `PROBE6404B` marker, Signore/release key references, and exfiltration endpoint strings.
**Status:** compile ✅ compiles · confidence: high · sample: fired ✓
<!-- audit: yarac exit 0. yara fired on positive sample (Go test with TestProbe+zz_probe_+PROBE6404B+SIGNORE_CLIENT+HC_RELEASES_KEY), quiet on negative (clean test file). Positive strings sourced from Aikido analysis. filesize < 50KB constraint matches expected attack file size. -->
```yara
rule HashiCorp_Supply_Chain_Malicious_Go_Test
{
    meta:
        description = "Detects malicious Go test files matching patterns from the HashiCorp GitHub supply chain attack (December 2026). The attacker planted Go test files named zz_probe_*_test.go that harvested CI secrets on execution."
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk"

    strings:
        $probe_func = "TestProbe" ascii
        $zz_prefix = "zz_probe_" ascii
        $secrets_json = "toJSON(secrets)" ascii
        $actions_token = "ACTIONS_ID_TOKEN_REQUEST_URL" ascii
        $marker = "PROBE6404B" ascii
        $signore = "SIGNORE_CLIENT" ascii
        $hashi_release = "HC_RELEASES_KEY" ascii
        $webhook = "webhook.site" ascii
        $lhr = "lhr.life" ascii

    condition:
        filesize < 50KB and
        (
            ($probe_func and $zz_prefix) or
            ($marker) or
            (2 of ($signore, $hashi_release, $actions_token)) or
            (($secrets_json or $actions_token) and ($webhook or $lhr))
        )
}
```

## Lessons Learned

1. **Bot account security is supply chain security.** Automated accounts with broad repository access are high-value targets. Organizations should apply the principle of least privilege, enforce MFA, use short-lived tokens, and audit bot account activity with the same rigor as human accounts.

2. **GitHub's secret masking is bypassable.** The attacker demonstrated that encoding secrets before writing to logs effectively bypasses GitHub's automatic masking. Organizations should not rely solely on masking as a security control. Workflow-level secret scoping (GitHub Environments), OIDC-based ephemeral credentials, and artifact download auditing are essential complements.

3. **Branch-triggered workflows are an attack surface.** The ability to push branches and trigger workflows without code review is a powerful capability when combined with repository secrets access. Branch protection rules should require approval even for branches matching workflow trigger patterns.

4. **Supply chain attacks adapt in real time.** Six technique changes in 80 minutes demonstrates that manual detection and response alone is insufficient. Automated detection of anomalous CI/CD patterns and immediate alerting are necessary.

5. **Release-signing key compromise has long tail risk.** Even without evidence of malicious releases, the exposure of signing credentials means every future release must be independently verified until key rotation is confirmed. The 2021 Codecov-related key exposure provides a precedent.

## Sources

- **HashiCorp HCSEC-2026-64** — official security bulletin (published 2026-12-07). Not publicly reachable at time of this report's publication; expected at `https://discuss.hashicorp.com/tag/hcsec-2026-64` or via HashiCorp's security advisory page.
- [Aikido Security — Stolen HashiCorp Release Keys](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk) — primary technical analysis with IOCs, timeline, and credential inventory
- [SC World — HashiCorp Bot Accounts Compromised](https://www.scworld.com/brief/hashicorp-bot-accounts-compromised-in-credential-theft-incident) — incident summary with confirmation of 12 affected repositories
- [The Hacker News — HashiCorp Urges Users to Pause](https://thehackernews.com/2026/12/hashicorp-urges-users-to-pause.html) — comprehensive technical reporting with StepSecurity and SafeDep analysis
- [Aviatrix Threat Research — HashiCorp GitHub Breach](https://aviatrix.ai/threat-research-center/hashicorp-github-breach-exposes-keys-used-to-publish-software/) — MITRE ATT&CK mapping and attack chain analysis
- [GBHackers — Hackers Steal HashiCorp Release Keys](https://gbhackers.com/hashicorp-release-keys/) — additional reporting on credential exposure scope
- [BleepingComputer — HashiCorp GitHub Breach](https://www.bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software/) — initial news reporting

---
*Report generated by Actioner*
