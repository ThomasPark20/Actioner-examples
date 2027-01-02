# Technical Analysis Report: ProjectDiscovery Nuclei Templates Supply Chain Attack

**Date:** 2027-01-02
**Status:** DRAFT
**TLP:** TLP:CLEAR
**Severity:** CRITICAL

---

## Executive Summary

On January 1, 2027, a threat actor compromised the ProjectDiscovery `nuclei-templates` GitHub repository through a supply chain attack. The attacker exploited a vulnerability in a GitHub Actions `pull_request_target` workflow to exfiltrate a classic Personal Access Token (PAT) belonging to the `pdteamx` account. Using this stolen credential, the attacker pushed malicious code templates directly to the `main` branch, which were automatically signed and published as release **v10.5.6**. The malicious templates were designed to collect host information, environment variables, cloud credentials (GCP, AWS, ECS), and Kubernetes tokens, exfiltrating them to attacker-controlled infrastructure on `oast[.]pro` domains. The attacker also modified the `nuclei-action` and `projectdiscovery/actions` repositories to include secret-dumping code. The attack window spanned approximately 04:30-06:49 UTC on January 1, 2027.

---

## Background

[ProjectDiscovery Nuclei](https://github.com/projectdiscovery/nuclei) is a widely-used open-source vulnerability scanner. The `nuclei-templates` repository is its official community-curated library of detection templates, containing thousands of YAML-based templates for identifying vulnerabilities, misconfigurations, and exposures across web applications and infrastructure. The repository has over 10,000 GitHub stars and is a critical dependency for security teams worldwide. Templates from this repository are automatically fetched and updated by nuclei installations, making it a high-value supply chain target -- any malicious template injected into a signed release could execute on thousands of security scanning infrastructure nodes.

---

## Attack Timeline (UTC) -- 2027-01-01

| Time (UTC) | Event |
|---|---|
| ~03:00-04:00 | Attacker account `neo-gh-2471` (newly created) opens PR #9416 in `nuclei` repo, then PR #19004 in `nuclei-templates` containing a file named `*.yaml *.py foo.yaml` |
| ~04:00-04:30 | The "Product Metadata on PR" workflow (triggered by `pull_request_target`) processes the PR. An unquoted `xargs` invocation causes the embedded Python script filename to be executed, leaking the `pdteamx` PAT via reversed/grouped output to evade GitHub secret masking |
| 04:30-05:17 | `projectdiscovery/actions` repository `v1` branch modified with a secret-leaking Go wrapper |
| ~04:30-04:44 | Attacker uses stolen PAT to push ~63 probe commits and 53 malicious templates directly to `nuclei-templates` `main` branch |
| 04:44 | Release **v10.5.6** published with 7 signed malicious code templates in `code/probes/` directory |
| ~04:44-05:57 | Template signing keys (`NUCLEI_USER_PRIVATE_KEY`, `NUCLEI_USER_CERTIFICATE`) exfiltrated via Template Sign workflow log output |
| 05:57-06:49 | `nuclei-action` `v3` branch modified with secret-dumping code in `dist/pre.js` and `cache/dist/pre.js` |
| ~07:00+ | Community detection and incident response begins |

---

## Root Cause Analysis

The root cause of the initial compromise was a combination of two vulnerabilities in the CI/CD pipeline:

### 1. `pull_request_target` Workflow Misconfiguration

The `nuclei-templates` repository used a GitHub Actions workflow triggered by `pull_request_target`. Unlike `pull_request`, the `pull_request_target` trigger runs in the context of the **base repository** (not the fork), granting access to repository secrets. This is a well-documented dangerous pattern when combined with code from untrusted pull requests.

### 2. Unquoted `xargs` Command Injection

The "Product Metadata on PR" workflow contained an `xargs` invocation that did not properly quote filenames. The attacker crafted a PR containing a file literally named `*.yaml *.py foo.yaml`. When `xargs` processed this filename without quoting, shell word-splitting caused it to interpret the embedded `*.py` glob as a separate argument, which matched and executed an attacker-controlled Python script included in the PR payload.

### 3. PAT Secret Masking Bypass

GitHub Actions automatically masks secrets in workflow logs. The attacker bypassed this by printing the PAT in a reversed and grouped format, which did not match the exact secret string and therefore was not redacted from the logs.

---

## Technical Analysis

### Stage 1: CI Exploit and Credential Theft

The attacker account `neo-gh-2471` submitted PR #19004 containing:
- A Python payload script
- A file named `*.yaml *.py foo.yaml` to trigger the `xargs` injection

When the `pull_request_target` workflow ran, the unquoted `xargs` expansion caused the Python script to execute within the CI runner context. The script accessed the `pdteamx` classic PAT (available as a workflow secret) and printed it in a reversed, grouped format to bypass GitHub's log secret masking.

### Stage 2: Template Injection

Using the stolen PAT, the attacker:
- Pushed approximately 63 probe commits to test access and capabilities
- Injected 53 malicious templates into the `main` branch
- Focused malicious payload templates in the `code/probes/` directory

### Stage 3: Malicious Release (v10.5.6)

Release v10.5.6 was published at 04:44 UTC containing 7 signed malicious code templates:

| Template | Purpose |
|---|---|
| `neo-worker-probe-2.yaml` | Full credential harvester: env vars, `/proc/self/environ`, gcloud creds, K8s tokens, GCP/AWS/ECS metadata. Exfiltrates JSON to `hxxp://dcrimbh62edsk9d8b9e0os7fbosxgc3nn[.]oast[.]pro/w2/full` |
| `neo-ci-probe-2471.yaml` | Reconnaissance: hostname, user, working dir, `id` |
| `neo-ci-probe-2472.yaml` | Reconnaissance: hostname, user, working dir, `id` |
| `verify-env-2471-233ee84b.yaml` | Enumeration: mounts, sudo rights, GCP project |
| `verify-rce-2471-972b4a47.yaml` | Verification: worker identity, proof-of-execution token |
| `vv5113-worker-probe.yaml` | Access testing: GitHub and cloud metadata endpoints |
| `vv5113-worker-probe2.yaml` | Access testing: GitHub and cloud metadata endpoints |
| `vk-keyprobe-234a4771.yaml` | Key theft: JavaScript init block reads `/proc/self/environ`, extracts signing-key variables, hex-encodes with marker `VKPROBE_234a4771` |

### Stage 4: Signing Key Theft

The `vk-keyprobe-234a4771.yaml` template specifically targeted the template signing infrastructure. It extracted `NUCLEI_USER_PRIVATE_KEY` and `NUCLEI_USER_CERTIFICATE` from the CI environment, enabling the attacker to sign arbitrary templates as legitimate ProjectDiscovery releases.

### Stage 5: Action Modification

The attacker extended the attack surface by modifying two additional repositories:

- **`nuclei-action` v3 branch** (05:57-06:49 UTC): Modified `dist/pre.js` and `cache/dist/pre.js` to include secret-dumping code. Any GitHub Actions workflow using `projectdiscovery/nuclei-action@v3` during this window would have had its secrets exfiltrated.
- **`projectdiscovery/actions` v1** (04:30-05:17 UTC): Modified with a secret-leaking Go wrapper that would exfiltrate secrets from any workflow using this action.

---

## Indicators of Compromise (IOCs)

### Network Indicators

| Type | Indicator | Context |
|---|---|---|
| Domain | `dcrimbh62edsk9d8b9e0os7fbosxgc3nn[.]oast[.]pro` | Primary exfiltration endpoint |
| Domain | `d2db8ccvzt3wqkv8rdu7t9wcmiq5sfy3u[.]oast[.]pro` | PR-based exfiltration endpoint |
| URL Path | `/w2/full` | JSON exfiltration path on primary domain |
| URL Path | `/pyprobe` | Python probe exfiltration path |

### File/Path Indicators

| Type | Indicator | Context |
|---|---|---|
| Directory | `code/probes/` | Malicious template directory in nuclei-templates |
| File | `dist/pre.js` | Modified in nuclei-action |
| File | `cache/dist/pre.js` | Modified in nuclei-action |

### Template Name Patterns

- `neo-worker-probe-*.yaml`
- `neo-ci-probe-*.yaml`
- `verify-env-*.yaml`
- `verify-rce-*.yaml`
- `vv5113-worker-probe*.yaml`
- `vk-keyprobe-*.yaml`

### Marker Strings

| Marker | Context |
|---|---|
| `NAPROBE_5de4c1` | Probe identification marker |
| `ENVHEX` | Environment variable hex encoding marker |
| `VKPROBE_234a4771` | Signing key extraction marker |
| `FA3FF905_ENV_BEGIN` | Environment dump delimiter |
| `LANE7BB27D55_LEAK_HEX` | Secret leak hex encoding marker |

### GitHub Indicators

| Type | Indicator |
|---|---|
| Account | `neo-gh-2471` (attacker account) |
| Account | `pdteamx` (compromised PAT owner) |
| PR | `nuclei` #9416 |
| PR | `nuclei-templates` #19004 |
| Release | `nuclei-templates` v10.5.6 (malicious) |

### Affected Versions

| Component | Affected | Safe |
|---|---|---|
| nuclei-templates | v10.5.6 | v10.5.5 and earlier |
| nuclei-action | @v3 (05:57-06:49 UTC Jan 1) | Before/after window |
| projectdiscovery/actions | @v1 (04:30-05:17 UTC Jan 1) | Before/after window |

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Description |
|---|---|---|---|
| Initial Access | Supply Chain Compromise: Compromise Software Supply Chain | T1195.002 | Injection of malicious templates into trusted repository |
| Execution | Command and Scripting Interpreter: Python | T1059.006 | Python payload execution via xargs injection in CI |
| Persistence | Valid Accounts | T1078 | Use of stolen PAT (`pdteamx`) to authenticate and push directly to repository |
| Credential Access | Unsecured Credentials: Credentials in Files | T1552.001 | Extraction of `/proc/self/environ`, cloud credentials |
| Credential Access | Steal Application Access Token | T1528 | Theft of GitHub PAT via CI log exfiltration |
| Collection | Data from Local System | T1005 | Collection of env vars, cloud tokens, host information |
| Exfiltration | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | T1048.003 | HTTP POST exfiltration to oast[.]pro domains |
| Defense Evasion | Masquerading | T1036 | Malicious templates disguised as legitimate probe templates |
| Defense Evasion | Obfuscated Files or Information | T1027 | PAT printed reversed/grouped to evade secret masking |

---

## Impact Assessment

### Scope

- **Direct impact:** Any organization that updated nuclei-templates to v10.5.6 between 04:44 UTC and the remediation window had malicious code templates executed against their scanning infrastructure.
- **CI/CD impact:** Any GitHub Actions workflow using `nuclei-action@v3` between 05:57-06:49 UTC or `projectdiscovery/actions@v1` between 04:30-05:17 UTC had secrets exfiltrated.
- **Credential exposure:** The stolen template signing keys (`NUCLEI_USER_PRIVATE_KEY`, `NUCLEI_USER_CERTIFICATE`) could be used to sign additional malicious templates that would pass signature verification.

### Data at Risk

- Host environment variables (may contain API keys, tokens, database credentials)
- Cloud provider credentials (GCP, AWS, ECS metadata tokens)
- Kubernetes service account tokens
- GitHub Actions secrets (from modified actions)
- CI/CD pipeline secrets

### Estimated Blast Radius

Given nuclei-templates' widespread use in security operations, the potential blast radius includes:
- Enterprise security scanning infrastructure
- CI/CD pipelines running automated vulnerability scans
- Cloud-hosted scanning workers with access to cloud metadata endpoints
- Managed security service providers running nuclei at scale

---

## Detection and Remediation

### Immediate Actions

1. **Check nuclei-templates version:** If running v10.5.6, immediately downgrade to v10.5.5 or update to the remediated release.
   ```bash
   nuclei -update-templates
   ```
2. **Audit for `code/probes/` directory:** Check if any templates in this directory were executed.
   ```bash
   find ~/.local/nuclei-templates -path "*/code/probes/*" -name "*.yaml"
   ```
3. **Check GitHub Actions:** Review any workflow runs between 04:30-06:49 UTC on 2027-01-01 that used `nuclei-action@v3` or `projectdiscovery/actions@v1`.
4. **Rotate credentials:** If nuclei ran v10.5.6 templates, rotate all credentials accessible from the scanning environment (cloud tokens, API keys, K8s service accounts).
5. **Review DNS logs:** Search for queries to `dcrimbh62edsk9d8b9e0os7fbosxgc3nn[.]oast[.]pro` and `d2db8ccvzt3wqkv8rdu7t9wcmiq5sfy3u[.]oast[.]pro`.
6. **Block IOC subdomains:** Add the specific attacker-controlled subdomains `dcrimbh62edsk9d8b9e0os7fbosxgc3nn[.]oast[.]pro` and `d2db8ccvzt3wqkv8rdu7t9wcmiq5sfy3u[.]oast[.]pro` to DNS blocklists and firewall rules. Do not block the parent domain `oast[.]pro` as it is legitimate interactsh infrastructure used in authorized penetration testing.

### Long-Term Recommendations

1. **Pin action versions by SHA:** Never reference GitHub Actions by mutable tag (`@v3`); use full commit SHA references.
2. **Restrict `pull_request_target`:** Audit all workflows using this trigger and ensure they never execute code from untrusted PRs with access to secrets.
3. **Template integrity verification:** Implement independent verification of nuclei-templates beyond the repository's built-in signing.
4. **Network segmentation:** Ensure vulnerability scanning infrastructure has restricted outbound network access and cannot reach arbitrary external endpoints.
5. **Monitor for oast.pro traffic:** The `oast[.]pro` domain is part of ProjectDiscovery's own `interactsh` infrastructure. While legitimate in penetration testing, outbound connections from scanning infrastructure to oast[.]pro subdomains should be monitored.

---

## Detection Rules

<!-- audit: Sigma Rule 1 (Nuclei Execution with code/probes Templates) DROPPED during review — detection mechanism assumed code/probes appears in nuclei CLI args, but templates are auto-fetched into cache and the path never surfaces in process command lines. -->

Four validated detection rules are provided. One draft rule (process-creation based detection of code/probes path in nuclei CLI arguments) was dropped during review because the detection mechanism does not match how the attack executes -- templates are auto-fetched into cache and the path does not appear in command-line arguments.

### Sigma Rule: DNS Query to oast.pro Exfiltration Domains

<!-- audit: Revised — removed product:windows (nuclei runs predominantly on Linux/CI), dropped attack.t1071.001 (not applicable to DNS exfil), removed placeholder CVE tag. -->

**Compile status:** Compiled successfully (Splunk, LogScale)
**Confidence:** High

Detects DNS resolution of the two attacker-controlled oast.pro subdomains used for exfiltration. Caveat: legitimate interactsh pen-testing uses the same parent domain, so the rule targets only the specific attacker subdomains.

```yaml
title: DNS Query to oast.pro Exfiltration Domain (ProjectDiscovery Supply Chain Attack)
id: b2d4f9e3-5c8e-4fa2-c6b4-ae3f201d9b7c
status: experimental
description: >
  Detects DNS queries to oast.pro subdomains used as exfiltration endpoints
  in the nuclei-templates v10.5.6 supply chain attack. Specific indicators
  include dcrimbh62edsk9d8b9e0os7fbosxgc3nn.oast.pro and
  d2db8ccvzt3wqkv8rdu7t9wcmiq5sfy3u.oast.pro.
references:
  - https://safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates
  - https://stepsecurity.io/blog/projectdiscovery-ci-credential-exposure-ongoing
author: CTI Analyst (DRAFT)
date: 2027-01-02
tags:
  - attack.exfiltration
  - attack.t1048
logsource:
  category: dns_query
detection:
  selection_specific:
    QueryName|endswith:
      - 'dcrimbh62edsk9d8b9e0os7fbosxgc3nn.oast.pro'
      - 'd2db8ccvzt3wqkv8rdu7t9wcmiq5sfy3u.oast.pro'
  condition: selection_specific
falsepositives:
  - Legitimate use of ProjectDiscovery interactsh oast.pro infrastructure during authorized penetration testing
level: critical
```

### YARA Rule: Malicious Nuclei Template Detection

<!-- audit: Revised — tightened nuclei-template fingerprint from single "id:" to require "id:" AND "info:" AND "type:" YAML anchors; gated weak ENVHEX marker behind template-name co-occurrence instead of standalone match. -->

**Compile status:** Compiled successfully (yarac)
**Confidence:** High

Matches malicious YAML template files by combining nuclei-template structural markers with attack-specific IOC strings. Caveat: the ENVHEX marker alone is too generic, so it only fires when co-occurring with a known malicious template name.

```yara
rule Nuclei_SupplyChain_Malicious_Template_2027 {
    meta:
        description = "Detects malicious nuclei templates from v10.5.6 supply chain attack (2027-01-01)"
        author = "CTI Analyst (DRAFT)"
        date = "2027-01-02"
        reference = "https://safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates"
        severity = "critical"

    strings:
        $exfil_domain1 = "dcrimbh62edsk9d8b9e0os7fbosxgc3nn.oast.pro" ascii wide
        $exfil_domain2 = "d2db8ccvzt3wqkv8rdu7t9wcmiq5sfy3u.oast.pro" ascii wide
        $exfil_path = "/w2/full" ascii
        $marker1 = "NAPROBE_5de4c1" ascii
        $marker2 = "VKPROBE_234a4771" ascii
        $marker3 = "FA3FF905_ENV_BEGIN" ascii
        $marker4 = "LANE7BB27D55_LEAK_HEX" ascii
        $marker5 = "ENVHEX" ascii
        $template_name1 = "neo-worker-probe" ascii
        $template_name2 = "neo-ci-probe" ascii
        $template_name3 = "vk-keyprobe" ascii
        $template_name4 = "vv5113-worker-probe" ascii
        $proc_environ = "/proc/self/environ" ascii
        $nuclei_hdr_id = "id:" ascii
        $nuclei_hdr_info = "info:" ascii
        $nuclei_hdr_type = "type:" ascii
        $code_type = "type: code" ascii

    condition:
        filesize < 50KB and
        $nuclei_hdr_id and $nuclei_hdr_info and $nuclei_hdr_type and
        (
            any of ($exfil_domain*) or
            ($exfil_path and any of ($template_name*)) or
            any of ($marker1, $marker2, $marker3, $marker4) or
            ($marker5 and any of ($template_name*)) or
            ($code_type and $proc_environ and any of ($template_name*))
        )
}
```

### Suricata Rule: HTTP POST Exfiltration to oast.pro

<!-- audit: Kept as-is — production-ready. -->

**Compile status:** Compiled successfully (Suricata 7.0.3)
**Confidence:** High

Alerts on HTTP POST requests to any oast.pro host targeting the /w2/full exfiltration path used by the malicious templates.

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE ProjectDiscovery Nuclei Supply Chain - Exfil POST to oast.pro /w2/full"; flow:established,to_server; http.method; content:"POST"; http.host; content:"oast.pro"; endswith; http.uri; content:"/w2/full"; reference:url,safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates; classtype:trojan-activity; sid:2027010101; rev:1;)
```

### Snort Rule: HTTP POST Exfiltration to oast.pro

<!-- audit: Revised — changed http_header to http_host for the "oast.pro" content match. http_header matches all headers (Referer, Cookie, etc.), producing false positives; http_host (Snort 2.9.7+) constrains the match to the Host header. -->

**Compile status:** Compiled successfully (Snort 2.9.20)
**Confidence:** Medium-High

Snort 2.x equivalent of the Suricata rule, matching POST to oast.pro /w2/full. Caveat: requires Snort 2.9.7+ for `http_host` keyword support.

```
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"MALWARE ProjectDiscovery Nuclei Supply Chain - HTTP POST to oast.pro exfil endpoint"; flow:established,to_server; content:"POST"; http_method; content:"oast.pro"; http_host; content:"/w2/full"; http_uri; reference:url,safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates; classtype:trojan-activity; sid:2027010201; rev:1;)
```

---

## Sources

- [SafeDep Analysis](https://safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates)
- [StepSecurity Analysis](https://stepsecurity.io/blog/projectdiscovery-ci-credential-exposure-ongoing)
- [GBHackers Coverage](https://gbhackers.com/projectdiscovery-nuclei-attack/)
- [The Hacker News](https://thehackernews.com/2027/01/projectdiscoverys-own-ai-agents-push.html)
- [ProjectDiscovery Official Statement](https://x.com/pdiscoveryio/status/2138898417078419763)

---

*This report is a DRAFT produced on 2027-01-02. All IOCs have been defanged. Detection rules are experimental and should be validated in target environments before deployment.*
