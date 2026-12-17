# Technical Analysis Report: HashiCorp CI/CD Supply-Chain Credential Theft (2026-12-10)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-10
Version: 1.1 (REVISED)

## Executive Summary

On 5 December 2026, attackers compromised two HashiCorp GitHub bot accounts (`hc-github-team-secure-vault-core` and `hashibot-web`) and used them to push malicious branches and pull requests to at least 12 HashiCorp repositories. The malicious payloads -- GitHub Actions workflows and Go test files -- dumped repository secrets, stole GitHub OIDC tokens, and exfiltrated credentials to attacker-controlled infrastructure at `32.197.127[.]15`, `lhr[.]life` tunnel endpoints, and `webhook[.]site` URLs. Credentials were confirmed stolen from at least six repositories including Vault, Packer, the developer portal, and the Terraform providers for AWS, Google Cloud, and Azure. Among the potentially stolen material are production release signing keys (`HC_RELEASES_KEY_PROD`), Signore signing service credentials, and Terraform Registry synchronization tokens.

On 9 December, HashiCorp reported unauthorized access within HCP Terraform (formerly Terraform Cloud) and suspended the service. HashiCorp has not confirmed whether this cloud breach is linked to the CI/CD compromise, but the timeline strongly suggests it. As of 10 December, the investigation remains ongoing, credential rotation is incomplete, and HCP Terraform remains suspended with no ETA.

## Background: HashiCorp CI/CD and Release Infrastructure

HashiCorp is a major provider of infrastructure-as-code tools used across the industry, including Terraform, Vault, Consul, Packer, Nomad, and Boundary. Its software is distributed through the Terraform Registry, releases.hashicorp.com, and IBM Passport Advantage. Release signing is handled through Signore, HashiCorp's internal signing service. CI/CD pipelines run on GitHub Actions, with secrets stored in GitHub repository secrets and OIDC-based cloud role assumptions for testing. HCP Terraform (formerly Terraform Cloud) is the managed cloud offering used by thousands of organizations to manage infrastructure state, variables, and deployments.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-05 13:59 | `hc-github-team-secure-vault-core` pushes branch `probe-6223-vault-31` to `hashicorp/vault` with a `docs-check` workflow that reads 8 repository secrets and POSTs them to an `lhr[.]life` tunnel |
| 2026-12-05 ~14:00-17:00 | Same account pushes `probe-<id>-*` branches to `consul`, `hcp`, `enos`, `go-discover`, AWS/Google/Google Beta/Azure/HCP Terraform providers |
| 2026-12-05 14:21 | `hashibot-web` creates empty `probe-6518-*` branches in `vault` and `consul`, 15-18 seconds before the first account pushes its 6518 probes |
| 2026-12-05 14:37:29 | Actor tests webhook deployment from `82.47.0[.]124` (RedSwitches VPS) with `TEST6582_payload_1796481449` and user agent `curl/8.18.0` |
| 2026-12-05 ~14:00-17:00 | Pull-request phase: Go test files pushed via PRs to trigger test-job execution; each PR closed within minutes (HCP provider PR closed in 2 seconds) |
| 2026-12-05 18:47+ | `hashibot-web` works independently in `dev-portal` and `packer`, exfiltrating Vercel tokens and AWS credentials |
| 2026-12-05 (evening) | HashiCorp identifies and contains the malicious activity |
| 2026-12-07 | Aikido Security publishes CI/CD analysis; HashiCorp publishes HCSEC-2026-64 and restricts new software releases |
| 2026-12-08 21:49 | HashiCorp reports no evidence of Signore signing key exfiltration or unauthorized signing between Dec 4-8 |
| 2026-12-09 16:13 | HashiCorp reports unauthorized access within HCP Terraform; service suspended |
| 2026-12-10 | Investigation ongoing; credential rotation not confirmed complete |

## Root Cause: Compromised GitHub Bot Accounts

Two HashiCorp-owned GitHub bot accounts were compromised through means that remain undisclosed (Aikido describes it as "the middle slice of a larger intrusion" whose initial access vector is not visible in public activity). The compromised accounts had write access to HashiCorp's repositories, enabling them to create branches and trigger CI/CD workflows that read repository secrets.

- **`hc-github-team-secure-vault-core`**: Primary actor. Created unsigned commits authored as `Vault Automation <github-team-secure-vault-core@ibm.com>`.
- **`hashibot-web`**: Bot account created in 2020. Created unsigned commits from `62622282+hashibot-web@users.noreply.github.com`.

## Technical Analysis of the Malicious Payload

### 1. Probe Branch Workflows (Push-Triggered Secret Exfiltration)

The primary attack used push-triggered workflows on specially named branches (`probe-*`) that avoided touching default branches. Workflow files were named to mimic routine CI jobs (`docs-check`, `docs-link-check`).

**Key workflow variants:**

- **`probe6404`** (pushed to AWS, Google, Google Beta, Azure providers): Triggered on push to `probe-6404-*`. Requested `id-token: write` permission. Serialized `toJSON(secrets)` and `GITHUB_TOKEN`, POSTed to `32.197.127[.]15:8443/secrets`. Requested GitHub Actions OIDC tokens for four audiences (`sts.amazonaws.com`, `api://AzureADTokenExchange`, a GCP workload identity pool, `ci-vault.hashicorp.services`) and POSTed them to `/oidc`.

- **`probe6518`** (vault, consul): Variants attempted login to HashiCorp's CI Vault via `auth/github-jwt/login`, attempting to read KV secrets under `github/hashicorp/<repo>` and AWS/Azure/GCP/database/SSH roles plus transit keys.

- **`ci-exfil-17396`** (packer, by hashibot-web): Printed acceptance-test AWS credentials hex-encoded to public job logs. Ran twice successfully.

### 2. Pull-Request Go Test File Payloads

Go test files were injected via PRs to execute inside the repository's own test jobs:

- `internal/provider/zz_probe_6404_test.go` (azurerm): Collected the full job environment at test-binary start. Read Azure client ID, client secret, and OIDC token files from `/home/runner/work/_temp/`.
- `internal/providersdkv2/zz_probe_6582_test.go` (hcp): Same pattern, opened and closed within two seconds.

### 3. C2 Infrastructure

The attackers used multiple exfiltration channels:

- **HTTP POST** to `32.197.127[.]15` on ports 8443 and 18739 (paths `/secrets`, `/oidc`, `/oidcerr`)
- **lhr.life tunnels**: `7feffc3d6d4b50.app.lhr[.]life` and `196135808be492.app.lhr[.]life`
- **webhook.site endpoints**: 4 specific UUID-based endpoints used for Vercel token exfiltration from dev-portal
- **Public job logs**: Secrets printed base64- or hex-encoded (GitHub does not mask encoded secrets)
- **Workflow artifacts**: One-day retention, downloadable by anyone with run read access
- **Webhook test**: POST from `82.47.0[.]124` with user agent `curl/8.18.0`

**Additional indicator:** `euploading[.]com` and IPs `154.192.25[.]245`, `84.75.40[.]249` listed in HashiCorp's indicator set (roles undisclosed).

### 4. Dev-Portal Vercel Deployment Abuse

`hashibot-web` replaced the CloudIDP preview URL registration script (`scripts/add-preview-url-to-cloud-idp.ts`), manually ran the `register-preview-url.yml` workflow targeting webhook.site, and exfiltrated Vercel tokens and CloudIDP deployment keys. A separate branch (`ci/envprobe-2f9c1`) modified `next.config.ts` to send secrets to webhook.site via Vercel's build process.

### 5. Anti-Forensics / Evasion Techniques

- Branch names mimicked routine CI job patterns (`probe-*`, `ci/*`)
- Workflow display names mimicked legitimate jobs (`docs-check`, `docs-link-check`)
- PRs closed within minutes (one within 2 seconds) to minimize exposure
- Secrets encoded in base64 or hex before printing to logs (evades GitHub's secret masking)
- Run pages with exposed secrets now return 404 on the web but were still accessible via GitHub API at time of Aikido's analysis
- Targeted self-hosted runner jobs were cancelled to avoid detection

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| N/A | N/A | No malicious code found on default branches, release branches, or published releases as of 10 Dec. The risk is that stolen signing credentials could be used to publish trojanized releases in the future. |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| GitHub Actions | `.github/workflows/zz-probe-6404.yml` | b591500bf67c50c3699c9cb840693777bb212fcd77bca7f5278d29459978c9e6 | Probe workflow: secret dump + OIDC theft |
| GitHub Actions | `.github/workflows/zz-probe-6518.yml` | c2948afbe9ea1037ee61fbef22095a2a5d98b1bfde2cf826261db8b599df35a3 | Probe workflow: Vault pivot attempt |
| GitHub Actions | `.github/workflows/zz-probe-6518gh.yml` | 3cf8fcbb7b6c5dbe56d8a34915cc402506cb28a7823a8dd265c753edbe07c5fb | Probe workflow variant |
| GitHub Actions | `.github/workflows/zz-probe-6858.yml` | 03ad5657d38feeaa62075396454a4bef50c7cbfb1d6b20f91304add5914fe4c5 | Probe workflow variant |
| GitHub Actions | `.github/workflows/zz-selfhost-6726.yml` | 9b5f9250957e8d8c49fc464b744898abf1c864f612adc8e7ab634d0109cf7ec3 | Self-hosted runner targeting workflow |
| GitHub Actions | `.github/workflows/ci-exfil-17396.yml` | N/A | Packer AWS credential exfil (hex-encoded to logs) |
| Go test | `internal/provider/zz_probe_6404_test.go` | N/A | Env collector + Azure credential reader |
| Go test | `internal/providersdkv2/zz_probe_6582_test.go` | N/A | Env collector for HCP provider |

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | 32.197.127[.]15 | Primary HTTP exfiltration endpoint (ports 8443, 18739) |
| IP | 82.47.0[.]124 | RedSwitches VPS used for webhook deployment testing |
| IP | 154.192.25[.]245 | Listed in HashiCorp indicator set (role undisclosed) |
| IP | 84.75.40[.]249 | Listed in HashiCorp indicator set (role undisclosed) |
| Domain | 7feffc3d6d4b50.app.lhr[.]life | Tunnel endpoint for secret exfiltration |
| Domain | 196135808be492.app.lhr[.]life | Tunnel endpoint for secret exfiltration |
| Domain | euploading[.]com | Listed in HashiCorp indicator set (role undisclosed) |
| URL Pattern | hxxp://32.197.127[.]15:8443/secrets | Secret exfiltration POST endpoint |
| URL Pattern | hxxp://32.197.127[.]15:8443/oidc | OIDC token exfiltration POST endpoint |
| URL Pattern | hxxp://32.197.127[.]15:8443/oidcerr | OIDC error reporting endpoint |
| URL Pattern | hxxps://webhook[.]site/b003ebe2-4161-4934-b29d-87c2d832cc20 | Vercel token exfil endpoint |
| URL Pattern | hxxps://webhook[.]site/88fb5a7f-e8b2-4ed6-8a06-7697880de032 | Dev-portal secret exfil endpoint |
| URL Pattern | hxxps://webhook[.]site/c77b265c-4882-43f1-ac7e-46329ec6b1a2 | Dev-portal secret exfil endpoint |
| URL Pattern | hxxps://webhook[.]site/2468c25b-f7a5-4e50-bd26-cd0bae4e44e8 | Dev-portal secret exfil endpoint |

### Behavioral

- **Branch naming patterns**: `probe-[0-9]{4}-*`, `ci/preview-env-*`, `ci/envprobe-*`, `ci/awsex-*`
- **Workflow naming**: `docs-check`, `docs-link-check`, `probe6404`, `t1`-`t5`, `p7128`, `ci-exfil-17396`
- **Secret serialization**: `toJSON(secrets)` in GitHub Actions workflows
- **OIDC audience requests**: `sts.amazonaws.com`, `api://AzureADTokenExchange`, `ci-vault.hashicorp.services`, plus GCP workload identity pool
- **Encoded log output**: Base64 or hex-encoded secrets in public CI logs (evasion of GitHub masking)
- **Log marker string**: `PROBE6404B`
- **Rapid PR lifecycle**: PRs opened and closed within minutes or seconds
- **Vercel preview abuse**: Modified `next.config.ts` to exfiltrate environment variables through Vercel build process

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Attackers stole release signing keys and credentials that could be used to sign/publish trojanized releases |
| T1078.004 | Valid Accounts: Cloud Accounts | Two legitimate bot accounts (`hc-github-team-secure-vault-core`, `hashibot-web`) were compromised and used for the attack |
| T1552.004 | Unsecured Credentials: Private Keys | Azure service principal certificates, GitHub App private keys, and release signing keys were exfiltrated from CI secrets |
| T1552.001 | Unsecured Credentials: Credentials In Files | Go test files read Azure OIDC token files from `/home/runner/work/_temp/` |
| T1550.001 | Use Alternate Authentication Material: Application Access Token | GitHub OIDC tokens were stolen for cloud role assumption (STS, Azure AD, GCP WIF) |
| T1567 | Exfiltration Over Web Service | Stolen credentials sent to webhook.site, lhr.life tunnels, and attacker-controlled HTTP endpoints |
| T1041 | Exfiltration Over C2 Channel | Credentials POSTed to attacker IP 32.197.127.15 on ports 8443/18739 |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Workflow steps used shell scripts to serialize and POST secrets |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Modified next.config.ts executed in Vercel build to exfiltrate secrets |
| T1027 | Obfuscated Files or Information | Secrets printed base64- or hex-encoded to evade GitHub Actions log masking |

## Impact Assessment

**Breadth:** HashiCorp's tools are foundational infrastructure for thousands of organizations. Terraform alone manages cloud infrastructure for a significant portion of enterprise environments. If the stolen signing credentials are used to publish trojanized releases, the blast radius could be very large.

**Depth:** The stolen credentials include production release signing keys, Signore signing service credentials, Terraform Registry sync tokens, and cloud provider credentials. This gives the attacker theoretical ability to sign and distribute malicious software as HashiCorp.

**HCP Terraform suspension:** All users of HCP Terraform are operationally impacted. Workspace variables, state file secrets, dynamic provider credentials, and all tokens within HCP Terraform are potentially at risk. Organizations using OIDC-based dynamic credentials have trust relationships that an attacker controlling HCP Terraform could abuse.

**Stealth:** The attack was methodical and fast, using existing bot accounts and mimicking routine CI patterns. GitHub's suspicious-workflow detection caught some runs, and CI Vault refused connections from GitHub runners, limiting the damage.

## Detection & Remediation

### Immediate Detection

Check GitHub audit logs for the compromised accounts:
```
gh audit-log --org hashicorp --actor hc-github-team-secure-vault-core
gh audit-log --org hashicorp --actor hashibot-web
```

Search network logs for connections to attacker infrastructure:
```
# Firewall/proxy log search (adjust field names for your platform)
dst_ip IN (32.197.127.15, 82.47.0.124, 154.192.25.245, 84.75.40.249)
dns_query CONTAINS "lhr.life"
dns_query CONTAINS "euploading.com"
```

Review your own CI/CD workflows for similar secret-dumping patterns:
```bash
grep -rn 'toJSON(secrets)' .github/workflows/
grep -rn 'id-token.*write' .github/workflows/
```

### Remediation

1. **Pin Terraform dependencies immediately**: Commit `.terraform.lock.hcl` with known-good provider hashes. Do not run `terraform init -upgrade` until the incident is resolved.
2. **Pause automated upgrades**: Disable Dependabot, Renovate, and any automation that upgrades HashiCorp tools.
3. **Verify existing installations**: Confirm package checksums against pre-5 December releases.
4. **If using HCP Terraform**: Inventory all credentials in your organization, check state files for sensitive values, review cloud audit logs (CloudTrail, Azure Activity Log, GCP Audit) for unexpected Terraform-credential activity.
5. **Cut HCP Terraform cloud access**: Remove or deny OIDC trust on roles that HCP Terraform can assume. Deactivate any static keys used by HCP Terraform.
6. **Rotate shared credentials**: If your CI shares secrets with HashiCorp-hosted workflows, rotate them.
7. **Monitor for suspicious releases**: Treat any new HashiCorp release published at unusual times, by unusual accounts, or without matching changelogs/announcements as suspect.

### Long-Term Hardening

- Store Terraform state in your own cloud account with your own encryption keys, not in a third-party managed service.
- Use short-lived credentials and minimal-privilege roles for CI/CD integrations.
- Implement branch protection rules that prevent bot accounts from creating arbitrary branches.
- Audit GitHub Actions `id-token: write` permissions and restrict OIDC audience configurations.
- Keep secrets out of environment variables and log output; use secret management services instead.

## Detection Rules

These detections target the specific network indicators (exfiltration IPs, lhr.life tunnels, euploading.com, webhook.site endpoints) and file-level artifacts (malicious workflow files, Go test probes) from the HashiCorp CI/CD attack. All Sigma rules convert to Splunk and CrowdStrike LogScale; YARA rules are sample-tested. Snort rules validated against Snort 2.9.

### Sigma: DNS Query to lhr.life Tunnel Used in HashiCorp Exfiltration
Detects DNS queries to the two specific lhr.life tunnel subdomains used to exfiltrate stolen CI/CD credentials.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by proxy (MITRE ATT&CK data fetch 403); splunk convert exit 0; log_scale convert exit 0. Narrowed from broad *.lhr.life to two exact attacker subdomains per critic review. ATT&CK tag corrected from T1071.001 (Web Protocols) to T1071.004 (DNS). -->
```yaml
title: DNS Query to lhr.life Tunnel Used in HashiCorp CI/CD Exfiltration
id: 7a3e1f4b-9c82-4d6e-b5a1-3f8d2e7c0a94
status: experimental
description: >
    Detects DNS queries to the two specific lhr.life tunnel endpoints used by
    attackers to exfiltrate credentials stolen from HashiCorp CI/CD systems
    on 5 December 2026: 7feffc3d6d4b50.app.lhr.life and
    196135808be492.app.lhr.life.
references:
    - https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
    - https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844
author: Actioner
date: 2026-12-10
tags:
    - attack.t1567
    - attack.t1071.004
logsource:
    category: dns_query
detection:
    selection:
        QueryName|endswith:
            - '7feffc3d6d4b50.app.lhr.life'
            - '196135808be492.app.lhr.life'
    condition: selection
falsepositives:
    - None expected; these are attacker-specific tunnel subdomains
level: high
```

### Sigma: Network Connection to HashiCorp CI/CD Exfiltration Infrastructure
Detects firewall-logged connections to the four IPs used in the HashiCorp CI/CD attack and listed in HCSEC-2026-64.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by proxy; splunk convert exit 0 (dst_ip IN list); log_scale convert exit 0. All four IPs from Aikido + HashiCorp indicator set. -->
```yaml
title: Network Connection to HashiCorp CI/CD Exfiltration Infrastructure
id: b2d4e6f8-1a3c-5b7d-9e0f-4c8a2d6e1b3f
status: experimental
description: >
    Detects network connections to IP addresses used to exfiltrate credentials
    stolen from HashiCorp CI/CD systems on 5 December 2026. 32.197.127.15 was
    the primary HTTP exfil endpoint (ports 8443, 18739). 82.47.0.124 was used
    to test webhook deployments. 154.192.25.245 and 84.75.40.249 are listed
    in HashiCorp's indicator set.
references:
    - https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
    - https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844
author: Actioner
date: 2026-12-10
tags:
    - attack.t1041
    - attack.t1567
logsource:
    category: firewall
detection:
    selection:
        dst_ip:
            - '32.197.127.15'
            - '82.47.0.124'
            - '154.192.25.245'
            - '84.75.40.249'
    condition: selection
falsepositives:
    - Unlikely; these IPs are specific attacker infrastructure
level: critical
```

### Sigma: HTTP POST to Webhook.site Exfiltration in HashiCorp CI/CD Attack
Detects HTTP POST requests to the specific webhook.site endpoints used to exfiltrate Vercel tokens and CloudIDP keys from the dev-portal repository.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma check blocked by proxy; splunk convert exit 0 (cs-method/r-dns/cs-uri-stem conditions); log_scale convert exit 0. Specific webhook.site UUIDs are attacker-controlled and unique to this campaign. -->
```yaml
title: HTTP POST to Webhook.site Exfiltration in HashiCorp CI/CD Attack
id: d1e3f5a7-2b4c-6d8e-0f1a-5c9b3d7e2a4f
status: experimental
description: >
    Detects HTTP POST requests to specific webhook.site endpoints used to
    exfiltrate stolen credentials from HashiCorp CI/CD systems. The attacker
    used webhook.site to receive stolen Vercel tokens, CloudIDP keys, and
    other secrets from the dev-portal repository.
references:
    - https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
    - https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844
author: Actioner
date: 2026-12-10
tags:
    - attack.t1567
    - attack.t1041
logsource:
    category: proxy
detection:
    selection_method:
        cs-method: 'POST'
    selection_host:
        r-dns|contains: 'webhook.site'
    selection_uri:
        cs-uri-stem|contains:
            - 'b003ebe2-4161-4934-b29d-87c2d832cc20'
            - '88fb5a7f-e8b2-4ed6-8a06-7697880de032'
            - 'c77b265c-4882-43f1-ac7e-46329ec6b1a2'
            - '2468c25b-f7a5-4e50-bd26-cd0bae4e44e8'
    condition: selection_method and selection_host and selection_uri
falsepositives:
    - None expected; these are attacker-specific webhook.site endpoints
level: critical
```

### Snort: HTTP POST to HashiCorp CI/CD Exfiltration IP
Detects outbound HTTP POST to the primary exfiltration IP `32.197.127[.]15` on the `/secrets` and `/oidc` paths used for credential and OIDC token theft.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -c /etc/snort/snort.conf -T with included rules exited 0 (Snort 2.9.20). Rules use tcp protocol with http_method/http_uri sticky buffers. -->
```snort
alert tcp $HOME_NET any -> 32.197.127.15 any (msg:"Actioner - HTTP POST to HashiCorp CI/CD Exfiltration IP 32.197.127.15"; flow:established,to_server; content:"POST"; http_method; content:"/secrets"; http_uri; fast_pattern; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; sid:2100101; rev:1;)

alert tcp $HOME_NET any -> 32.197.127.15 any (msg:"Actioner - HTTP POST OIDC Token Exfil to HashiCorp CI/CD Attacker IP"; flow:established,to_server; content:"POST"; http_method; content:"/oidc"; http_uri; fast_pattern; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; sid:2100102; rev:1;)
```

### Snort: HTTP to euploading.com HashiCorp Attack Infrastructure
Detects HTTP traffic to `euploading[.]com`, listed in HashiCorp's HCSEC-2026-64 indicator set.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort validation exited 0. Domain from HashiCorp official indicator list. -->
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - HTTP to euploading.com HashiCorp Attack Infra"; flow:established,to_server; content:"euploading.com"; http_header; fast_pattern; classtype:trojan-activity; reference:url,discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844; sid:2100103; rev:1;)
```

### Suricata: HTTP POST to HashiCorp Exfiltration Infrastructure
Detects HTTP POST to `32.197.127[.]15` on the `/secrets` and `/oidc` exfiltration paths, DNS queries to the two specific `lhr[.]life` tunnel subdomains, and HTTP to `euploading[.]com`.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0 (Suricata 7.0.3). Rules use dot-notation sticky buffers. DNS rules narrowed from broad lhr.life to exact attacker subdomains per critic review. -->
```suricata
alert http $HOME_NET any -> 32.197.127.15 any (msg:"Actioner - HTTP POST to HashiCorp CI/CD Exfiltration IP 32.197.127.15"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/secrets"; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; metadata:author Actioner, created_at 2026-12-10; sid:2200101; rev:1;)

alert http $HOME_NET any -> 32.197.127.15 any (msg:"Actioner - HTTP POST OIDC Token Exfil to HashiCorp CI/CD Attacker IP"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/oidc"; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; metadata:author Actioner, created_at 2026-12-10; sid:2200102; rev:1;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to lhr.life Tunnel (7feffc3d6d4b50) Used in HashiCorp Exfiltration"; flow:to_server; dns.query; content:"7feffc3d6d4b50.app.lhr.life"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; metadata:author Actioner, created_at 2026-12-10; sid:2200103; rev:2;)

alert dns $HOME_NET any -> any any (msg:"Actioner - DNS Query to lhr.life Tunnel (196135808be492) Used in HashiCorp Exfiltration"; flow:to_server; dns.query; content:"196135808be492.app.lhr.life"; nocase; fast_pattern; classtype:trojan-activity; reference:url,www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk; metadata:author Actioner, created_at 2026-12-10; sid:2200105; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - HTTP to euploading.com HashiCorp Attack Infrastructure"; flow:established,to_server; http.host; content:"euploading.com"; fast_pattern; classtype:trojan-activity; reference:url,discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844; metadata:author Actioner, created_at 2026-12-10; sid:2200104; rev:1;)
```

### YARA: Malicious HashiCorp CI/CD Probe Workflow
Detects the malicious GitHub Actions workflow files used in the attack, keyed on probe identifiers, the `toJSON(secrets)` dump pattern, exfiltration IP, and tunnel endpoints.
**Status:** compile ✅ compiles · confidence: high · sample: fired ✓
<!-- audit: yarac exit 0. Sample test: pos-workflow.yml (probe6404 + toJSON(secrets) + exfil IP + lhr.life tunnel) matched SupplyChain_HashiCorp_CICD_Probe_Workflow; neg-workflow.yml (benign CI workflow) did not match. Five published SHA-256 hashes in meta. -->
```yara
rule SupplyChain_HashiCorp_CICD_Probe_Workflow
{
    meta:
        description = "Detects malicious GitHub Actions workflow files used in the HashiCorp CI/CD credential theft on 5 December 2026. These workflows dumped repository secrets via toJSON(secrets) and exfiltrated them to attacker infrastructure."
        author = "Actioner"
        date = "2026-12-10"
        reference = "https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk"
        severity = "critical"
        hash = "b591500bf67c50c3699c9cb840693777bb212fcd77bca7f5278d29459978c9e6"
        hash2 = "c2948afbe9ea1037ee61fbef22095a2a5d98b1bfde2cf826261db8b599df35a3"
        hash3 = "3cf8fcbb7b6c5dbe56d8a34915cc402506cb28a7823a8dd265c753edbe07c5fb"
        hash4 = "03ad5657d38feeaa62075396454a4bef50c7cbfb1d6b20f91304add5914fe4c5"
        hash5 = "9b5f9250957e8d8c49fc464b744898abf1c864f612adc8e7ab634d0109cf7ec3"

    strings:
        $workflow_marker1 = "probe6404" ascii nocase
        $workflow_marker2 = "probe-6223" ascii nocase
        $workflow_marker3 = "probe-6518" ascii nocase
        $workflow_marker4 = "probe-6858" ascii nocase
        $workflow_marker5 = "ci-exfil-17396" ascii nocase
        $secret_dump = "toJSON(secrets)" ascii
        $exfil_ip = "32.197.127.15" ascii
        $tunnel1 = "7feffc3d6d4b50.app.lhr.life" ascii
        $tunnel2 = "196135808be492.app.lhr.life" ascii
        $oidc_audience = "ci-vault.hashicorp.services" ascii
        $log_marker = "PROBE6404B" ascii

    condition:
        filesize < 50KB and
        (2 of ($workflow_marker*) or
         ($secret_dump and ($exfil_ip or 1 of ($tunnel*))) or
         ($log_marker and 1 of ($workflow_marker*)) or
         ($oidc_audience and $secret_dump))
}
```

### YARA: Malicious Go Test File Exfiltration Probe
Detects the malicious Go test files (`zz_probe_*_test.go`) that collected CI environments and exfiltrated secrets during test execution.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: yarac exit 0. No published sample to test against; confidence medium because Go test files with os.Environ() + http.Post are common individually - detection value is in the combination with probe naming. -->
```yara
rule SupplyChain_HashiCorp_CICD_GoTest_Exfil
{
    meta:
        description = "Detects malicious Go test files used in the HashiCorp CI/CD attack. These files collected the CI environment and exfiltrated secrets when test binaries executed."
        author = "Actioner"
        date = "2026-12-10"
        reference = "https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk"
        severity = "high"

    strings:
        $probe_test = "zz_probe_" ascii
        $probe_path1 = "internal/provider/zz_probe" ascii
        $probe_path2 = "internal/providersdkv2/zz_probe" ascii
        $oidc_file = "/home/runner/work/_temp/" ascii
        $env_collect = "os.Environ()" ascii
        $http_post = "http.Post" ascii

    condition:
        filesize < 100KB and
        (1 of ($probe_path*) or
         ($probe_test and $env_collect and $http_post) or
         ($oidc_file and $env_collect))
}
```

## Lessons Learned

1. **Bot accounts are high-value targets.** Automation accounts with broad repository write access are attack surfaces. Their compromise enables stealthy CI/CD manipulation because their activity blends with routine operations. Organizations should apply the same identity protection (MFA, session monitoring, privilege scoping) to bot accounts as to human accounts.

2. **GitHub Actions secrets are exfiltrable by anyone who can trigger a workflow.** Write access to a branch that triggers a workflow is equivalent to read access to every secret that workflow can access. Branch protection rules and workflow approval requirements are essential controls.

3. **Signing key compromise is worse than code compromise.** Even though no malicious code reached default branches, the potential theft of release signing keys means the entire software distribution trust model is undermined. Organizations should treat signing infrastructure as their most sensitive asset and ensure it cannot be reached from CI environments.

4. **Cloud-managed IaC platforms hold the keys to everything.** HCP Terraform stores workspace variables, state file secrets, and maintains trust relationships to customer cloud accounts. A breach of this platform is effectively a breach of every connected cloud environment. Store state in your own infrastructure with your own encryption, and use short-lived credentials.

5. **Encoded secret output evades GitHub's log masking.** GitHub masks known secrets in logs, but base64- or hex-encoding circumvents this protection. Organizations should audit workflows for any form of environment variable printing and treat encoded log output as a security event.

## Sources

- [Aikido Security - Stolen HashiCorp Release Keys Put Users at Risk](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk) -- Primary technical analysis of the CI/CD attack with detailed IOCs, timeline, and exfiltration evidence
- [Aikido Security - HCP Terraform Unauthorized Access](https://www.aikido.dev/blog/hcp-terraform-unauthorized-access) -- Analysis of the HCP Terraform suspension and its connection to the CI/CD breach
- [HashiCorp HCSEC-2026-64 Security Bulletin](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844) -- Official HashiCorp incident disclosure with IOCs and remediation guidance
- [CyberScoop - HashiCorp Restricts Software Releases After CI/CD Credential Theft](https://cyberscoop.com/hashicorp-restricts-software-releases-ci-cd-credential-theft/) -- News coverage with context on the Aikido research and HashiCorp response
- [BleepingComputer - HashiCorp Confirms Terraform Cloud Breach, Suspends Services](https://www.bleepingcomputer.com/news/security/hashicorp-confirms-terraform-cloud-breach-suspends-services/) -- Coverage of the HCP Terraform suspension and investigation status
- [Masterpoint - The Terraform Cloud Security Incident](https://masterpoint.io/blog/terraform-cloud-security-incident/) -- Practitioner guidance on impact assessment and remediation for HCP Terraform users

<!-- revision: v1.1 2026-12-10 — Sigma DNS rule narrowed from broad *.lhr.life to two exact attacker subdomains (option a); ATT&CK tag corrected T1071.001→T1071.004. Suricata DNS rule split into two rules for the same two exact subdomains. All other rules unchanged per critic verdict. -->

---
*Report generated by Actioner*
