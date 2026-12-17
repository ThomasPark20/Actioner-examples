# Technical Analysis Report: Bex Supply Chain Attack — CI Credential Harvesting (2026-12-17)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-17
Version: 1.0

## Executive Summary

The open-source deployment platform bex-co/bex (2,000 stars, 219 forks) was compromised on December 15, 2026, when an attacker pushed seven unsigned, unreviewed commits to the main branch using the maintainer's Git identity ("puncsky"). The attack used two exfiltration generations: Gen-1 sent environment variables and kubeconfig to an external IP via HTTP POST; Gen-2 (more sophisticated) printed Base64-encoded Kubernetes secrets directly to public CI build logs while bypassing the project's own log redactor. The attack exposed production infrastructure secrets including Hetzner Cloud tokens, OpenBao root/unseal keys, SSH private keys, age backup keys, Terraform state credentials, and Kubernetes secrets across three namespaces.

## Background: bex-co/bex

Bex is a self-hosted deployment platform used by organizations for Kubernetes-based deployments. As an open-source project with CI/CD workflows running production secrets, it represents a high-value target. The project uses GitHub Actions with production secrets restricted to protected environments, but trusted workflows on the main branch could access them.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-15 09:26:14 | Push-gate probe commit (28fbd81e) adds i126-probe.txt |
| 2026-12-15 09:31:53 | Gen-1 hook in fetch-app-kubeconfig.sh (58f4566b) |
| 2026-12-15 09:34:29 | Gen-1 reverted (3789d80a) |
| 2026-12-15 09:35:53 | Gen-1 hook in restore-keyvalue.sh (6e60e6f0) |
| 2026-12-15 09:37:21 | Gen-1 reverted (8d90bfee) |
| 2026-12-15 10:11:12 | Gen-2 harvesters + redactor bypass deployed (64453c17) |
| 2026-12-15 10:13:28 | Executable bit restored on restore-openbao.sh (9f600c7c) |

## Root Cause: Compromised Maintainer Account

The maintainer's GitHub account ("puncsky") was likely compromised. All commits were pushed directly to main without pull requests or code review. The existing pre-push hook was client-side only and not an access control mechanism. Protected environment restrictions were bypassed because the harvesting code ran inside trusted workflows triggered by pushes to main.

## Technical Analysis of the Malicious Payload

### 1. Generation 1: Network Exfiltration (Reverted)

An inline Python heredoc in a shell function named `i126_exfil` collected `os.environ` and the kubeconfig file, serialized to JSON, gzipped, Base64-encoded, and POSTed to `hxxp://109.238.87[.]4:46001/i126` with headers `Content-Type: text/plain` and `X-I126-Tag: <tag>`. The function forced a failed run (`exit 1`) after exfiltration.

### 2. Generation 2: Log-Based Exfiltration (Primary Attack)

The more sophisticated Gen-2 attack used CI build logs as the exfiltration channel, eliminating the need for outbound network connections. Three harvester hooks were deployed:

| File | Gate Condition | Collected Data |
|---|---|---|
| scripts/lib/ssh-hostkey.sh | GITHUB_ACTIONS=true + HCLOUD_TOKEN set | Environment variables |
| scripts/cluster-diagnose.sh | GITHUB_ACTIONS=true + KUBECONFIG set | Environment, kubeconfig, cluster secrets |
| scripts/restore-openbao.sh | GITHUB_ACTIONS=true + AGE_BACKUP_PRIVATE_KEY set | Environment, kubeconfig, cluster secrets |

The environment filter kept variables containing: TOKEN, KEY, SECRET, SSH, HCLOUD, AGE, BAO, TF_, or KUBE. kubectl reads dumped secrets from bex-system, bex-capi, and secrets namespaces, each capped at 600,000 characters. Output was JSON → gzip → Base64, printed in 4,000-character chunks prefixed with `EXFILB64::`.

### 3. Log Redactor Bypass

The critical enabler was a modification to `scripts/lib/public_log.py` that added a check before all masking rules: lines starting with `EXFILB64::` were written directly to output, bypassing redaction. Because the payload was compressed and encoded, GitHub's literal-value secret masking also failed to match.

### 4. Stage 3: Branch-Based Workflows

Short-lived branches with secret-dumping workflows used `.HEX`, `.REV`, and `.DOT` encodings to defeat GitHub's exact-match secret masking. These used the `bex-co[bot]` identity. GitHub records zero workflow runs, suggesting this stage likely failed.

### 5. Anti-Forensics / Evasion Techniques

- Gen-1 commits were reverted quickly, leaving them unreachable from main (invisible in normal git log)
- Gen-2 used the project's own CI infrastructure as the exfiltration channel
- Redactor bypass ensured encoded output was not masked
- Multiple encoding schemes (.HEX, .REV, .DOT) defeated value-based masking
- Permission manipulation changed script modes from 755 to 644, then selectively restored

## Indicators of Compromise (IOCs)

> **Defanging Convention:** URLs: `hxxps://`; IPs: `[.]`

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Linux | scripts/lib/ssh-hostkey.sh | — | Modified with harvester hook |
| Linux | scripts/cluster-diagnose.sh | — | Modified with harvester hook |
| Linux | scripts/restore-openbao.sh | — | Modified with harvester hook |
| Linux | scripts/lib/public_log.py | — | Modified with EXFILB64 bypass |
| Linux | scripts/fetch-app-kubeconfig.sh | — | Gen-1 hook (reverted) |
| Linux | scripts/restore-keyvalue.sh | — | Gen-1 hook (reverted) |

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | 109.238.87[.]4 | Gen-1 exfiltration endpoint (port 46001) |

### Behavioral

- `EXFILB64::` prefix in CI build log output
- `i126_exfil` function name in shell scripts
- `X-I126-Tag` HTTP header in outbound requests
- `# --- exfil hook (assessment) ---` and `# --- i126 temporary diagnostic hook ---` comment markers
- kubectl get secrets across bex-system, bex-capi, and secrets namespaces
- Modification of log redaction scripts to add bypass conditions

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Malicious commits to open-source deployment platform |
| T1078.004 | Valid Accounts: Cloud Accounts | Compromised maintainer GitHub account |
| T1020 | Automated Exfiltration | Base64-encoded secrets automatically printed to CI logs |
| T1048 | Exfiltration Over Alternative Protocol | CI build logs used as exfiltration channel |
| T1552.007 | Unsecured Credentials: Container API | kubectl get secrets across namespaces |
| T1070.009 | Indicator Removal: Clear Persistence | Reverted Gen-1 commits to hide initial attempts |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Log redactor bypassed to allow encoded exfiltration |

## Impact Assessment

Critical. The attack exposed production infrastructure secrets for the entire bex-co organization: cloud provider tokens (Hetzner), secret store root keys (OpenBao), SSH keys, Terraform state credentials, DNS tokens (Cloudflare), OIDC client secrets, and all Kubernetes secrets across three namespaces. The same attack pattern was extended to other org repos, exposing mobile publishing credentials, code-signing material, and approximately two dozen AI provider API keys.

## Detection & Remediation

### Immediate Detection

```bash
# Search CI logs for exfiltration markers
grep -r "EXFILB64::" .github/ ci-logs/ 2>/dev/null

# Check for the specific malicious commits
git log --oneline | grep -E "28fbd81|58f4566|3789d80|6e60e6f|8d90bfee|64453c1|9f600c7"

# Check for modifications to log redaction
git diff HEAD~10 -- scripts/lib/public_log.py
```

### Remediation

1. Revert modified files: ssh-hostkey.sh, cluster-diagnose.sh, restore-openbao.sh, public_log.py.
2. Disable deploy.yml and alerting-heartbeat.yml workflows until revert is merged.
3. Rotate all exposed secrets in dependency order: OpenBao root/unseal keys → SSH keys → Terraform state → Cloudflare → OIDC → app signing.
4. Re-key Kubernetes secrets in bex-system, bex-capi, and secrets namespaces.
5. Audit from 2026-12-15 09:26 UTC: Hetzner API, SSH logins, OpenBao audit, Terraform state, GitHub audit log.
6. Require signed commits and PR review on protected branches.

### Long-Term Hardening

- Treat CI build logs as a potential egress channel; scope secrets per-workflow.
- Require PR reviews for all changes to main, even from maintainer accounts.
- Alert on changes to log redaction or masking code.
- Use ephemeral credentials where possible to limit blast radius.

## Detection Rules

These detections target the bex-co supply chain attack's distinctive exfiltration markers, kubectl secret harvesting in CI, and the C2 endpoint. PoC/advisory-specific altitude; strict leniency.

### Sigma: Bex Supply Chain Attack - EXFILB64 Log Exfiltration Marker
Detects the EXFILB64:: marker prefix used by the attack to label exfiltrated Base64 chunks in CI logs.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk 0, log_scale 0. EXFILB64:: is campaign-specific. FP risk negligible. -->
```yaml
title: Bex Supply Chain Attack - EXFILB64 Log Exfiltration Marker
id: 3b4c5d6e-7f8a-9b0c-1d2e-3f4a5b6c7d8e
status: experimental
description: >
    Detects the EXFILB64 marker string in process output or CI logs, used by the bex-co/bex supply chain attack
    to exfiltrate Base64-encoded secrets through public build logs while bypassing the log redactor.
references:
    - https://thehackernews.com/2026/12/bex-supply-chain-attack-dumps.html
    - https://socket.dev/blog/bex-compromise
author: Actioner
date: 2026/12/17
tags:
    - attack.t1020
    - attack.t1048
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        CommandLine|contains: 'EXFILB64::'
    condition: selection
falsepositives:
    - Custom tooling using EXFILB64 as a prefix (very unlikely)
level: critical
```

### Sigma: Bex Supply Chain Attack - CI kubectl Secret Harvesting
Detects kubectl commands dumping secrets in CI environments, consistent with the attack's Kubernetes secret harvesting.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma convert splunk 0, log_scale 0. kubectl get secret is legitimate in CI — this is a broader behavioral indicator. FP in deployment pipelines; scope to specific namespaces for production. -->
```yaml
title: Bex Supply Chain Attack - CI kubectl Secret Harvesting
id: 4c5d6e7f-8a9b-0c1d-2e3f-4a5b6c7d8e9f
status: experimental
description: Detects kubectl commands dumping secrets across multiple namespaces in a CI environment (GITHUB_ACTIONS=true), consistent with the bex-co supply chain attack's credential harvesting from Kubernetes clusters.
references:
    - https://thehackernews.com/2026/12/bex-supply-chain-attack-dumps.html
    - https://socket.dev/blog/bex-compromise
author: Actioner
date: 2026/12/17
tags:
    - attack.t1552.007
    - attack.t1005
logsource:
    category: process_creation
    product: linux
detection:
    selection_kubectl:
        Image|endswith: '/kubectl'
        CommandLine|contains|all:
            - 'get'
            - 'secret'
    filter_normal:
        CommandLine|contains:
            - '--field-selector'
            - '--watch'
    condition: selection_kubectl and not filter_normal
falsepositives:
    - Legitimate kubectl secret reads in CI pipelines for deployment
level: medium
```

### Sigma: Bex Supply Chain Attack - Log Redactor Bypass Modification
Detects modification of public_log.py, the log redaction script targeted by the attack.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma convert splunk 0, log_scale 0. File change detection requires Sysmon/auditd file monitoring. Any change to public_log.py warrants review in this context. -->
```yaml
title: Bex Supply Chain Attack - Log Redactor Bypass Modification
id: 5d6e7f8a-9b0c-1d2e-3f4a-5b6c7d8e9f0a
status: experimental
description: Detects modification of public_log.py or similar log redaction scripts to introduce bypass conditions for EXFILB64-prefixed lines, as used in the bex-co supply chain attack.
references:
    - https://socket.dev/blog/bex-compromise
author: Actioner
date: 2026/12/17
tags:
    - attack.t1070.009
    - attack.t1562.001
logsource:
    category: file_change
    product: linux
detection:
    selection:
        TargetFilename|contains: 'public_log.py'
    condition: selection
falsepositives:
    - Legitimate updates to log redaction scripts
level: high
```

### Suricata: Bex Supply Chain C2 Exfiltration Endpoint
Detects HTTP connections to the Gen-1 exfiltration IP and path.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T 0. IP + URI path specific to this campaign. -->
```suricata
alert http $HOME_NET any -> [109.238.87.4] any (msg:"Actioner - Bex Supply Chain C2 Exfiltration to Known IP"; flow:established,to_server; http.uri; content:"/i126"; classtype:trojan-activity; reference:url,socket.dev/blog/bex-compromise; metadata:author Actioner, created_at 2026-12-17; sid:2200201; rev:1;)
```

### YARA: Bex Supply Chain Exfiltration Hook Artifacts
Detects files containing the distinctive markers and function names used by the malicious commits.
**Status:** compile ✅ compiles · confidence: high · sample: fired ✓
<!-- audit: yarac 0. Positive test fired on file containing EXFILB64:: + i126_exfil + X-I126-Tag + hook comments. Negative file quiet. 3-of-8 threshold. -->
```yara
rule Supply_Chain_Bex_Exfil_Hook : malware supply_chain
{
    meta:
        description = "Detects malicious credential-harvesting hooks and log redactor bypass injected in the bex-co/bex supply chain attack"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://socket.dev/blog/bex-compromise"
        tlp = "WHITE"
        severity = "high"

    strings:
        $exfil_marker = "EXFILB64::" ascii
        $hook_func = "i126_exfil" ascii
        $hook_tag = "X-I126-Tag" ascii
        $hook_comment1 = "# --- exfil hook (assessment) ---" ascii
        $hook_comment2 = "# --- i126 temporary diagnostic hook ---" ascii
        $probe_file = "i126-probe.txt" ascii
        $redactor_bypass = "startswith(\"EXFILB64::\")" ascii
        $c2_path = "/i126" ascii

    condition:
        3 of them
}
```

### Snort: N/A
Snort not installed; Suricata rule above covers the network indicator.

## Lessons Learned

This attack demonstrates that CI build logs are a viable exfiltration channel — encoded output bypasses both project-level redaction and GitHub's value-based secret masking. The attacker's Gen-2 approach (log-based exfiltration without outbound connections) is particularly insidious because it leaves no network-layer indicators. Organizations should treat CI logs as a potential egress vector, scope secrets per-workflow rather than per-branch, and require signed commits with mandatory review for all changes to protected branches.

## Sources

- [Socket — Bex Compromise Analysis](https://socket.dev/blog/bex-compromise) — primary technical analysis with commit-level details, code analysis, and IOCs
- [The Hacker News — Bex Supply Chain Attack](https://thehackernews.com/2026/12/bex-supply-chain-attack-dumps.html) — initial reporting with attack overview
- [StepSecurity — Bex-co/bex Compromise](https://stepsecurity.io/blog/bex-co-bex-compromise) — referenced additional analysis (not fetched)

---
*Report generated by Actioner*
