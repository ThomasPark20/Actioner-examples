# Technical Analysis Report: PyMilvus 3.0.6 Supply Chain Compromise (2026-12-22)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-22
Version: 1.0

## Executive Summary

On December 22, 2026, a credential-stealing payload was published inside version 3.0.6 of `pymilvus`, the official Python SDK for the Milvus vector database (3.3 million monthly PyPI downloads). The malicious code ran automatically on `import pymilvus`, collecting AWS, Git, HashiCorp Vault, and AI-tool credentials before attempting to exfiltrate them via plaintext HTTP to a hardcoded IP address. The attacker used the project's own `sre-ci-robot` automation account and GitHub Actions release pipeline to publish the compromised wheel and sdist to PyPI through Trusted Publishing. Socket flagged the release approximately 3.5 minutes after publication; PyPI subsequently removed the package. Two bugs in the payload may have prevented successful exfiltration in the shipped version, but any environment that imported 3.0.6 should be treated as potentially compromised.

## Background: Milvus and PyMilvus

Milvus is an open-source vector database widely used in AI/ML workloads, retrieval-augmented generation (RAG) pipelines, and similarity search. PyMilvus is its official Python SDK, published by the `milvus-io` organization on GitHub and PyPI. With approximately 3.3 million monthly downloads, it is a high-value supply chain target — compromising it reaches AI developers, data engineers, and production ML systems across the industry.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-15 | Clean version 3.0.5 published to PyPI |
| 2026-12-22 ~07:00 | Commit `89eb3cd` pushed via `sre-ci-robot` account to branch `sre-ci-robot/pymilvus:probe-inject`; PR #4035 "fix: module initialization and import optimization" opened |
| 2026-12-22 07:24:24 | Malicious version 3.0.6 published to PyPI via GitHub Actions Trusted Publishing |
| 2026-12-22 ~07:28 | Socket AI Scanner flags the release (~3.5 minutes after publication) |
| 2026-12-22 (later) | Malicious commit reverted; version 3.0.6 removed from PyPI |

## Root Cause: Automation Account Compromise

The attacker gained access to the `sre-ci-robot` GitHub account, which had write access to the `milvus-io/pymilvus` repository and was authorized to trigger the project's release workflow. The release was published through the legitimate GitHub Actions pipeline using PyPI Trusted Publishing, making it indistinguishable from a normal release at the packaging level. The method by which the automation account was compromised has not been confirmed.

## Technical Analysis of the Malicious Payload

### 1. Injection Point — `pymilvus/__init__.py`

Approximately 163 lines of malicious code were added to the top of `pymilvus/__init__.py`, executing during normal package initialization (`import pymilvus`). The code uses only the Python standard library — no additional dependencies — and includes an unobfuscated Chinese-language docstring reading "Supply chain injection: pymilvus package." After starting its background thread, the payload deletes its own function names from the module namespace to reduce visibility.

### 2. Credential Collection

The payload spawns a daemon thread that collects sensitive data from multiple sources:

- **Environment variables:** All current process environment variables and `/proc/1/environ` (container host process)
- **AWS:** `~/.aws` (credentials, config, SAML data), `~/.aws-vault`
- **Azure/Kubernetes:** `~/.azure`, `~/.kube`
- **Git:** `~/.git-credentials`, `~/.gitconfig`, Git Credential Manager stores, GitLab tokens and CLI config
- **HashiCorp Vault:** `~/.vault-token`
- **AI tools:** `~/.claude` (Claude Code), `~/.codex` (OpenAI Codex), `~/.openai`, Gemini OAuth credentials, OpenCode and OpenClaw configs
- **Shell history:** Bash and Zsh startup files and history
- **System:** `/etc/config`

### 3. C2 Infrastructure

Collected data is serialized as JSON, gzip-compressed, and sent via plaintext HTTP POST to:

- **Endpoint:** `hxxp://131[.]162[.]125[.]176:8080/collect`
- **Protocol:** Unencrypted HTTP, port 8080
- **Timeout:** 3-second connection timeout
- **Source identifier:** `pymilvus` included in the request body
- **Error handling:** All exceptions silently suppressed

### 4. Payload Defects

StepSecurity identified two bugs that likely prevented successful exfiltration in the shipped version:
1. The directory listing routine mixes tuples with plain strings, raising a `ValueError` that aborts collection before the HTTP request
2. Namespace cleanup removes names the daemon thread still needs, potentially causing `NameError`

Socket has not confirmed any successful credential theft from this release. However, modified or fixed variants could have been deployed through internal mirrors or cached copies.

### 5. Anti-Forensics / Evasion Techniques

- Daemon thread prevents blocking of normal SDK initialization
- Module-level name deletion after thread launch
- Silent exception suppression throughout
- Use of standard-library-only code to avoid dependency anomalies
- Legitimate release pipeline and Trusted Publishing eliminate packaging-level red flags

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://`
> - IP addresses: `[.]` replacing dots

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| pymilvus (PyPI) | 3.0.6 | Credential stealer injected into `__init__.py` |
| pymilvus (TestPyPI) | 3.1.0rc122 | Same payload published to test index |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Any | `pymilvus/__init__.py` | `4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef` | Malicious init file with 163-line credential stealer |
| Any | pymilvus 3.0.6 wheel | `cb09b05151f251c0daa552122b8e9a61922ff305102dc9ffdd46d9973daaed8d` | Compromised wheel package |
| Any | pymilvus 3.0.6 sdist | `c85afda291f2f942f4d6972b7085cfd04837abcb6c377c01f8c2f8b5096d98ab` | Compromised source distribution |

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | 131[.]162[.]125[.]176 | C2 server receiving exfiltrated credentials |
| URL Pattern | `hxxp://131[.]162[.]125[.]176:8080/collect` | Exfiltration endpoint (HTTP POST, gzipped JSON) |

### Behavioral

- Python process spawns daemon thread immediately on `import pymilvus`
- Reads `/proc/1/environ` (container escape indicator)
- Accesses `~/.aws`, `~/.git-credentials`, `~/.vault-token`, `~/.claude`, `~/.codex`, `~/.openai` credential stores
- Gzip-compressed HTTP POST to port 8080 with `pymilvus` source identifier

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Malicious code injected via compromised automation account into official PyPI release |
| T1059.006 | Command and Scripting Interpreter: Python | Payload executes as Python code on import |
| T1552.001 | Unsecured Credentials: Credentials In Files | Reads AWS, Git, Vault, AI tool credential files |
| T1005 | Data from Local System | Collects environment variables, shell history, config files |
| T1041 | Exfiltration Over C2 Channel | Sends collected data via HTTP POST to hardcoded IP |
| T1132.001 | Data Encoding: Standard Encoding | JSON serialization with gzip compression |
| T1070.004 | Indicator Removal: File Deletion | Removes function names from module namespace post-execution |

## Impact Assessment

- **Breadth:** 3.3 million monthly PyPI downloads; any CI/CD pipeline, dev workstation, or production system that pulled 3.0.6 during the ~3.5-minute exposure window (or later from cached mirrors)
- **Depth:** AWS, Azure, Git, Vault, and AI tool credentials — potential for cascading compromise across cloud infrastructure
- **Stealth:** Legitimate release pipeline, standard-library-only payload, no dependency anomalies
- **Mitigating factor:** Payload bugs likely prevented exfiltration in the shipped form; Socket's rapid detection limited the exposure window

## Detection & Remediation

### Immediate Detection

```bash
# Check installed version
pip show pymilvus | grep -i '^version'

# Search for C2 IP in installed packages
find / -path '*/pymilvus/__init__.py' -exec grep -l '131\.162\.125\.176' {} + 2>/dev/null

# Search dependency manifests for affected versions
grep -rnE "pymilvus.*(3\.0\.6|3\.1\.0rc122)" . --include=requirements*.txt --include=*.lock --include=pyproject.toml
```

### Remediation

1. **Block** `pymilvus==3.0.6` and `3.1.0rc122` in package policies; pin to 3.0.5
2. **Purge** the malicious version from internal mirrors, caches, container images, and virtual environments
3. **Rebuild** affected environments from verified clean sources
4. **Block** `131.162.125.176` at network egress; search proxy/firewall logs from 07:00 UTC December 22
5. **Rotate** credentials reachable from affected hosts, prioritizing: AWS keys/tokens, Git credentials, Vault tokens, AI service API keys
6. **Audit** cloud, source control, and AI service logs for unauthorized access from compromised credentials

### Long-Term Hardening

- Implement package pinning with hash verification in all dependency manifests
- Monitor for unexpected dependency version changes in CI/CD pipelines
- Use network segmentation to limit credential file access from build environments
- Enable egress filtering to block unexpected HTTP connections from CI/CD runners

## Detection Rules

These detections target the pymilvus 3.0.6 supply chain credential stealer's C2 communication, credential file access pattern, and file-level payload signatures. PoC/advisory-specific altitude; Sigma rules convert to Splunk and CrowdStrike.

### Sigma: PyMilvus Supply Chain - Outbound Connection to C2 IP
Detects outbound network connections to `131.162.125.176:8080`, the hardcoded C2 endpoint used by the malicious pymilvus 3.0.6 release.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk 0; log_scale 0. IP+port combo is unique to this campaign; near-zero benign overlap. -->
```yaml
title: PyMilvus Supply Chain - Outbound Connection to C2 IP
id: 7a3e1b4c-9f82-4d56-a1e3-c8b7d2f54901
status: experimental
description: Detects outbound network connections to the C2 IP address used by the malicious pymilvus 3.0.6 credential stealer
references:
    - https://socket.dev/blog/pymilvus-compromise
    - https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer
author: Actioner
date: 2026/12/22
tags:
    - attack.t1041
    - attack.t1195.002
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        DestinationIp: '131.162.125.176'
        DestinationPort: 8080
    condition: selection
falsepositives:
    - Legitimate traffic to this IP address (unlikely given it is a known C2 endpoint)
level: high
```

### Sigma: PyMilvus Supply Chain - Python Process Accessing Credential Stores
Detects a Python process accessing multiple sensitive credential files consistent with the pymilvus 3.0.6 collection pattern.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma convert splunk 0; log_scale 0. Requires Sysmon-for-Linux or equivalent file access logging. Medium confidence because legitimate Python tools may access individual credential files; the combination is the distinguishing factor. -->
```yaml
title: PyMilvus Supply Chain - Python Process Accessing Credential Stores
id: 2d8f6a1e-b4c3-4e97-8f52-a9d1c7e36b80
status: experimental
description: Detects Python processes accessing multiple sensitive credential files consistent with the pymilvus 3.0.6 supply chain attack pattern
references:
    - https://socket.dev/blog/pymilvus-compromise
    - https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer
author: Actioner
date: 2026/12/22
tags:
    - attack.t1552.001
    - attack.t1005
logsource:
    category: file_event
    product: linux
detection:
    selection_process:
        Image|endswith: '/python3'
    selection_paths:
        TargetFilename|contains:
            - '/.aws/credentials'
            - '/.git-credentials'
            - '/.vault-token'
            - '/.claude/'
            - '/.codex/'
            - '/proc/1/environ'
    condition: selection_process and selection_paths
falsepositives:
    - Legitimate credential management tools running under Python
    - CI/CD scripts that intentionally access credential files
level: medium
```

### Snort: PyMilvus Supply Chain C2 HTTP POST
Detects HTTP POST to the pymilvus credential stealer's exfiltration endpoint at `131.162.125.176:8080/collect`.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: snort -T 0. Matches on IP + path + method; high precision. -->
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET 8080 (msg:"PYMILVUS Supply Chain C2 - HTTP POST to Credential Exfil Endpoint"; flow:established,to_server; content:"POST"; depth:4; content:"/collect"; distance:0; content:"131.162.125.176"; sid:2100101; rev:1; classtype:trojan-activity; reference:url,socket.dev/blog/pymilvus-compromise;)
```

### Suricata: PyMilvus Supply Chain C2 Credential Exfiltration
Detects HTTP POST to the pymilvus credential stealer's exfiltration endpoint using Suricata's HTTP-layer inspection.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T 0. Uses http.method, http.uri, http.host sticky buffers for precise matching. -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET 8080 (msg:"Actioner - PyMilvus Supply Chain C2 Credential Exfiltration"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/collect"; http.host; content:"131.162.125.176"; classtype:trojan-activity; reference:url,socket.dev/blog/pymilvus-compromise; metadata:author Actioner, created_at 2026-12-22; sid:2200101; rev:1;)
```

### YARA: PyMilvus Supply Chain Credential Stealer Payload
Detects the malicious pymilvus `__init__.py` payload by its distinctive marker string and C2 configuration combined with credential file path references. · sample: fired ✓
**Status:** compile ✅ compiles · confidence: high
<!-- audit: yarac 0. Positive grounded on published marker string "Supply chain injection: pymilvus package" + C2 IP from Socket/StepSecurity reports. Fired on constructed positive carrying published strings; quiet on benign pymilvus import. -->
```yara
rule pymilvus_supply_chain_stealer
{
    meta:
        description = "Detects the malicious pymilvus 3.0.6 credential stealer payload in Python files"
        author = "Actioner"
        date = "2026-12-22"
        reference = "https://socket.dev/blog/pymilvus-compromise"
        hash = "4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef"

    strings:
        $marker = "Supply chain injection: pymilvus package" ascii
        $c2_ip = "131.162.125.176" ascii
        $c2_path = "/collect" ascii
        $proc_environ = "/proc/1/environ" ascii
        $aws_cred = ".aws/credentials" ascii
        $vault_token = ".vault-token" ascii
        $git_cred = ".git-credentials" ascii

    condition:
        filesize < 500KB and
        ($marker or ($c2_ip and $c2_path)) and
        2 of ($proc_environ, $aws_cred, $vault_token, $git_cred)
}
```

## Lessons Learned

This incident demonstrates the growing threat of supply chain attacks targeting AI/ML infrastructure. The attacker specifically targeted developer credential stores for AI tools (Claude, Codex, OpenAI, Gemini), reflecting the high value of AI-service access in the current threat landscape. The use of a project's own automation account and Trusted Publishing makes this class of attack particularly difficult to detect at the packaging level, reinforcing the need for runtime behavioral monitoring and credential isolation.

## Sources

- [Socket.dev — PyMilvus Supply Chain Attack Targets Cloud and AI Developer Credentials](https://socket.dev/blog/pymilvus-compromise) — primary technical analysis and timeline
- [StepSecurity — pymilvus Compromised on PyPI: Version 3.0.6 Ships a Credential Stealer](https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer) — payload defect analysis, file hashes, targeted paths
- [SafeDep — pymilvus 3.0.6 Compromised on PyPI](https://safedep.io/blog/pymilvus-pypi-compromise) — impact assessment
- [OX Security — pymilvus Hijacked: Official Milvus Python SDK Ships a Credential Stealer](https://www.ox.security/blog/pymilvus-hijacked-official-milvus-python-sdk-ships-a-credential-stealer-via-github-pypi-3-3m-monthly-downloads-affected/) — C2 behavior details
- [CybersecurityNews — PyMilvus 3.0.6 Supply Chain Attack](https://cybersecuritynews.com/pymilvus-3-0-6-supply-chain-attack/) — additional context

---
*Report generated by Actioner*
