# Technical Analysis Report: PyXCP Supply Chain Attack - Credential Theft via Hijacked Maintainer Account (2026-12-24)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-24
Version: 1.0

## Executive Summary

On December 9, 2026, two malicious versions (0.31.1 and 0.31.2) of the `pyxcp` Python package were published to PyPI following the compromise of the maintainer's GitHub account. The attacker first hijacked the account to inject malicious GitHub Actions workflows across 24 repositories (beginning November 24), harvested CI secrets including PyPI tokens via a custom `deps-audit.yml` workflow (December 2-8), and then used those tokens to publish trojanized releases. The malicious packages function as import-time droppers: on installation, they download and execute platform-specific credential-stealing malware from `deployreport[.]io` infrastructure. The payload establishes systemd-based persistence on Linux, exfiltrates credentials over HTTP to a dedicated exfiltration endpoint, and maintains periodic DNS TXT beacon check-ins. Over 50 categories of credentials are targeted, including cloud providers (AWS, GCloud, Azure, OCI), package registries, container orchestration, secrets managers, VPN configurations, SSH keys, and cryptocurrency wallets. A kill switch environment variable (`PYXCP_TIMING_STUB=0`) can disable the payload.

## Background: pyxcp

`pyxcp` is a Python implementation of the XCP (Universal Measurement and Calibration Protocol) used in automotive ECU development and calibration. While not as widely downloaded as mainstream packages, it occupies a niche in automotive engineering, embedded systems development, and industrial control environments -- sectors where compromised credentials can provide access to sensitive operational technology networks and intellectual property.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-11-24 | **Wave 1:** Attacker pushes malicious GitHub Actions workflows to 24 repositories via hijacked maintainer account; commit message pattern: "chore: sync ci irxun2" |
| 2026-11-29 | **Wave 2:** Attacker publishes releases with trojanized executables across 24 repositories |
| 2026-12-02 to 2026-12-08 | **Wave 3:** `deps-audit.yml` workflow deployed to harvest PyPI publishing secrets from CI environments |
| 2026-12-09 00:39 | Malicious pyxcp 0.31.1 published to PyPI (sdist SHA-256: `11df2bfc...851117`) |
| 2026-12-09 16:34 | Malicious pyxcp 0.31.2 published to PyPI (wheel SHA-256: `9f7d9692...a3ce76`) |
| 2026-12-09 (later) | Compromise detected; malicious versions removed from PyPI |

## Root Cause: GitHub Account Hijack and CI Secret Theft

The attack chain originated with the compromise of the pyxcp maintainer's GitHub account. The specific method of account takeover has not been publicly confirmed, but the attacker demonstrated full control by:

1. **Injecting malicious workflows** across 24 repositories owned by the account, using consistently patterned commits ("chore: sync ci irxun2")
2. **Publishing trojanized release artifacts** from those repositories
3. **Deploying a secret-harvesting workflow** (`deps-audit.yml`) that extracted PyPI publishing tokens from GitHub Actions secrets
4. **Using the stolen PyPI token** to publish malicious pyxcp releases directly, bypassing the normal release process

This multi-wave approach suggests a methodical attacker who first established persistence across the account's repositories before targeting the highest-value asset: the PyPI publishing credentials.

## Technical Analysis of the Malicious Payload

### Stage 1: Python Dropper (Import-Time Execution)

The malicious code is injected into the pyxcp package such that it executes automatically when the package is imported (`import pyxcp`). The dropper:

- Checks for the kill switch environment variable `PYXCP_TIMING_STUB=0`; if set, the payload does not execute
- Determines the host operating system (Linux vs. Windows)
- Downloads the appropriate Stage 2 payload from C2 infrastructure
- On Linux: writes to `/tmp/pyxcp-tcg.bin`, makes it executable, and runs it
- On Windows: writes to `%TEMP%\pyxcp-tcg.exe` and executes it
- Includes a UCX loader component (SHA-256: `a8d400fc...20f04`) for bootstrapping

**Key hashes:**
- sdist 0.31.1: `11df2bfc74b56f80d4ac7cd252d9e33b2804a4343c97406e51383ca618851117`
- wheel 0.31.2: `9f7d96926e389c52664d5bf446dec8c3f277015eb927825922e2363c7ea3ce76`

### Stage 2: Platform-Specific Loader

**Linux:**
- Downloaded from `hxxp://dl[.]deployreport[.]io:8897/updates/linux64/latest`
- Drops the persistent credential stealer to `~/.local/bin/pip-http-cache`
- Installs systemd user-level persistence (see Persistence section)

**Windows:**
- Downloaded from `hxxps://deployreport[.]io/updates/win64/latest`
- Delivered as a `.pyd` file (SHA-256: `7468ddd0...c4186`)
- Windows PE payload: `acebd909a7cdc6d7de86522ba34866af2c2d45c2b99d87bec9bee9205192b002` (61,598 bytes)

### Stage 3: Credential Stealer

The final payload is a comprehensive credential harvester targeting over 50 credential categories:

**Cloud & Infrastructure:**
- AWS (`~/.aws/credentials`, `~/.aws/config`, environment variables)
- Google Cloud (`~/.config/gcloud/`)
- Azure (`~/.azure/`)
- Oracle Cloud Infrastructure (OCI)
- Kubernetes (`~/.kube/config`)
- Terraform (`~/.terraformrc`, `terraform.tfstate`)
- HashiCorp Vault tokens

**Development & CI/CD:**
- npm (`~/.npmrc`)
- PyPI (`~/.pypirc`)
- Cargo, Gem, Maven credentials
- Git credentials (`~/.git-credentials`, `.gitconfig`)
- Docker (`~/.docker/config.json`)
- Jenkins credentials
- GitLab runner tokens
- GitHub Actions secrets

**Network & VPN:**
- SSH keys (`~/.ssh/`)
- WireGuard configurations
- OpenVPN configurations

**Other:**
- Cryptocurrency wallet files
- Shell history (bash, zsh)

**Linux Stage 3 hash:** `44957f7be908f8c284bfe7506052d2625eccceb1a1dbca6ac92743567b629fbd`
**Windows Stage 3 hash:** `276ddc2a3ff1c6be0692a3532775e087db0786b281d31b72aeb545f7f03ca761`

Collected credentials are staged in `~/.cache/pip/http-v2/` using 32-character hexadecimal filenames to blend with legitimate pip cache artifacts.

### C2 Infrastructure

The attack uses dedicated C2 infrastructure on domain `deployreport[.]io` (IP: `65[.]108[.]137[.]221`) with role-specific subdomains:

| Subdomain | Port | Purpose |
|-----------|------|---------|
| `dl[.]deployreport[.]io` | 8897 (HTTP) | Payload download |
| `ex[.]deployreport[.]io` | 8898 (HTTP) | Credential exfiltration |
| `beacon[.]deployreport[.]io` | 53 (DNS TXT) | Periodic check-in beacon |
| `deployreport[.]io` | 443 (HTTPS) | Windows payload download |

**Exfiltration format:** `hxxp://ex[.]deployreport[.]io:8898/u<N>-<hostname>-<machine-id>`

The URL path encodes victim identification using a sequence number, hostname, and machine ID.

**DNS beacon:** The malware sends DNS TXT queries to `<hostname>-<machine-id>.beacon.deployreport[.]io` every 6 hours. Notably, these queries are sent directly to `1.1.1.1`, bypassing internal DNS resolvers -- likely to evade DNS-based monitoring and ensure reachability.

**Website injection:** A secondary injection vector was observed loading scripts from `sfqt6[.]com/ki9ao4wpdn/api`.

### Persistence Mechanism (Linux)

The malware installs two systemd user-level units:

**Service unit:** `~/.config/systemd/user/pip-cache-upd.service`
- Executes `pip-http-cache -b` (the credential stealer in background mode)

**Timer unit:** `~/.config/systemd/user/pip-cache-upd.timer`
- `OnBootSec=10min` -- triggers 10 minutes after user login
- `OnUnitActiveSec=6h` -- repeats every 6 hours

This provides persistent, recurring credential collection that survives reboots and blends with legitimate pip-related process names.

### Process Masquerading

The malware uses process names designed to appear benign in process listings:

| Process Name | Purpose |
|-------------|---------|
| `python3-config` | Initial dropper execution |
| `python3-config -s` | Dropper with stealth flag |
| `pip-http-cache` | Persistent credential stealer |
| `pip-http-cache -b` | Background mode credential stealer |

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs use defanged notation: `hxxp://` / `hxxps://` for URLs, `[.]` replacing dots in domains/IPs.

### Package / Software Level

| Package | Malicious Version | Hash (SHA-256) |
|---------|-------------------|----------------|
| pyxcp (PyPI sdist) | 0.31.1 | `11df2bfc74b56f80d4ac7cd252d9e33b2804a4343c97406e51383ca618851117` |
| pyxcp (PyPI wheel) | 0.31.2 | `9f7d96926e389c52664d5bf446dec8c3f277015eb927825922e2363c7ea3ce76` |

### File System

| Platform | Path | Hash (SHA-256) | Description |
|----------|------|----------------|-------------|
| Linux | `/tmp/pyxcp-tcg.bin` | -- | Stage 2 dropper (temporary) |
| Windows | `%TEMP%\pyxcp-tcg.exe` | -- | Stage 2 dropper (temporary) |
| Linux | `~/.local/bin/pip-http-cache` | -- | Persistent credential stealer binary |
| Linux | `~/.config/systemd/user/pip-cache-upd.service` | -- | Systemd persistence service unit |
| Linux | `~/.config/systemd/user/pip-cache-upd.timer` | -- | Systemd persistence timer unit |
| Linux | `~/.cache/pip/http-v2/` | -- | Credential stash directory (32-hex-char filenames) |
| Cross | UCX loader | `a8d400fce073cf570b3224f672fcbded5f9204547fe6e2b70fd2f14f5a820f04` | UCX loader component |
| Windows | Windows PE payload | `acebd909a7cdc6d7de86522ba34866af2c2d45c2b99d87bec9bee9205192b002` | Credential stealer (61,598 bytes) |
| Windows | Windows Stage 2 (.pyd) | `7468ddd013951471e47b081e22d10207c15ebd1a1fbd15c5d36140d9423c4186` | Windows loader module |
| Linux | Linux Stage 3 | `44957f7be908f8c284bfe7506052d2625eccceb1a1dbca6ac92743567b629fbd` | Linux credential stealer |
| Windows | Windows Stage 3 | `276ddc2a3ff1c6be0692a3532775e087db0786b281d31b72aeb545f7f03ca761` | Windows credential stealer |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | deployreport[.]io | Primary C2 domain |
| Subdomain | dl[.]deployreport[.]io | Payload download server |
| Subdomain | ex[.]deployreport[.]io | Exfiltration endpoint |
| Subdomain | beacon[.]deployreport[.]io | DNS TXT beacon |
| IP | 65[.]108[.]137[.]221 | C2 server IP |
| URL | `hxxp://dl[.]deployreport[.]io:8897/updates/linux64/latest` | Linux payload download |
| URL | `hxxps://deployreport[.]io/updates/win64/latest` | Windows payload download |
| URL Pattern | `hxxp://ex[.]deployreport[.]io:8898/u<N>-<hostname>-<machine-id>` | Exfiltration endpoint |
| DNS | `<hostname>-<machine-id>.beacon.deployreport[.]io` | TXT beacon query pattern (every 6h) |
| DNS | Direct queries to 1[.]1[.]1[.]1 | Resolver bypass |
| Domain | sfqt6[.]com | Secondary injection domain |
| URL | `hxxps://sfqt6[.]com/ki9ao4wpdn/api` | Website injection endpoint |

### Behavioral

- Python process drops executable to `/tmp/pyxcp-tcg.bin` or `%TEMP%\pyxcp-tcg.exe`
- Process named `python3-config` or `python3-config -s` executing from unexpected paths
- Process named `pip-http-cache` running (not a legitimate pip component)
- Systemd user timer/service with name `pip-cache-upd` created
- DNS TXT queries to `*.beacon.deployreport[.]io` every 6 hours
- Direct DNS queries to 1[.]1[.]1[.]1 bypassing configured resolvers
- HTTP traffic on non-standard ports 8897 (download) and 8898 (exfiltration)
- Files with 32-character hexadecimal names in `~/.cache/pip/http-v2/`

### Kill Switch

Setting the environment variable `PYXCP_TIMING_STUB=0` prevents the malicious payload from executing.

### GitHub Indicators

- Commits with message pattern "chore: sync ci irxun2" across repositories
- Workflow file `deps-audit.yml` added to `.github/workflows/`
- Activity across 24 repositories from the compromised maintainer account

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Trojanized pyxcp releases published to PyPI via stolen publishing token |
| T1078.004 | Valid Accounts: Cloud Accounts | Hijacked GitHub maintainer account to access CI/CD secrets |
| T1059.006 | Command and Scripting Interpreter: Python | Import-time Python code drops and executes payloads |
| T1105 | Ingress Tool Transfer | Downloads platform-specific payloads from deployreport[.]io |
| T1036.005 | Masquerading: Match Legitimate Name or Location | Processes named python3-config and pip-http-cache; stash in pip cache directory |
| T1543.002 | Create or Modify System Process: Systemd Service | pip-cache-upd.service and .timer for persistence |
| T1053.006 | Scheduled Task/Job: Systemd Timers | Timer-based recurring execution every 6 hours |
| T1552.001 | Unsecured Credentials: Credentials In Files | Harvests AWS, GCloud, Azure, SSH, Git, Docker, K8s, Vault credentials |
| T1005 | Data from Local System | Collects shell history, VPN configs, crypto wallets |
| T1041 | Exfiltration Over C2 Channel | HTTP POST to ex[.]deployreport[.]io:8898 |
| T1071.004 | Application Layer Protocol: DNS | DNS TXT beacons to beacon[.]deployreport[.]io every 6h |
| T1568 | Dynamic Resolution | DNS beacon queries encode hostname and machine-id in subdomain |
| T1480 | Execution Guardrails | Kill switch via PYXCP_TIMING_STUB=0 environment variable prevents payload execution |

## Impact Assessment

- **Breadth:** Any developer, CI/CD pipeline, or production system that installed pyxcp 0.31.1 or 0.31.2 during the exposure window is potentially compromised. The automotive/embedded systems focus means affected environments may include OT networks.
- **Depth:** Over 50 credential types targeted -- a single compromised host could yield cascading access to cloud infrastructure (AWS, Azure, GCP, OCI), source code repositories, container registries, secrets managers, CI/CD systems, and VPN/SSH access to internal networks.
- **Persistence:** Systemd timer ensures credential collection continues even after the initial Python package is removed, unless explicitly cleaned.
- **Stealth:** Process masquerading (pip-http-cache, python3-config), cache directory stashing, and DNS resolver bypass demonstrate a focus on evasion.
- **Supply Chain Amplification:** The 24-repository wave pattern suggests pyxcp was not the only target; other packages from the same maintainer account may have been compromised.

## Detection & Remediation

### Immediate Detection

```bash
# Check for compromised pyxcp versions
pip show pyxcp 2>/dev/null | grep -E '^Version: (0\.31\.1|0\.31\.2)$'

# Search for dropper artifacts
find /tmp -name 'pyxcp-tcg.*' 2>/dev/null
ls -la ~/.local/bin/pip-http-cache 2>/dev/null

# Check for persistence
systemctl --user list-timers 2>/dev/null | grep pip-cache-upd
ls -la ~/.config/systemd/user/pip-cache-upd.* 2>/dev/null

# Check for stash directory with suspicious files
find ~/.cache/pip/http-v2/ -type f 2>/dev/null | head -20

# Search for C2 domain in DNS logs
grep -r 'deployreport.io' /var/log/ 2>/dev/null

# Check running processes
pgrep -af 'pip-http-cache|python3-config' 2>/dev/null

# Check dependency manifests
grep -rnE "pyxcp.*(0\.31\.1|0\.31\.2)" . --include=requirements*.txt --include=*.lock --include=pyproject.toml 2>/dev/null
```

### Remediation

1. **Kill active processes:** Terminate any `pip-http-cache` or suspicious `python3-config` processes
2. **Remove persistence:** Delete `~/.config/systemd/user/pip-cache-upd.service` and `pip-cache-upd.timer`; run `systemctl --user daemon-reload`
3. **Remove artifacts:** Delete `~/.local/bin/pip-http-cache`, `/tmp/pyxcp-tcg.bin`, and contents of `~/.cache/pip/http-v2/`
4. **Block network IOCs:** Block `deployreport[.]io` (and all subdomains), `65[.]108[.]137[.]221`, and `sfqt6[.]com` at DNS and network egress; block ports 8897 and 8898 outbound
5. **Purge and pin:** Remove pyxcp 0.31.1/0.31.2 from all environments, mirrors, and caches; pin to the last known clean version (0.31.0 or earlier)
6. **Rotate credentials:** Rotate ALL credentials accessible from affected hosts, prioritizing: AWS, GCP, Azure, OCI keys; SSH keys; Git credentials; Docker registry tokens; Vault tokens; PyPI/npm/Cargo tokens; VPN configurations; Kubernetes configs
7. **Audit logs:** Search cloud provider, source control, CI/CD, and secrets manager audit logs for unauthorized access from potentially compromised credentials
8. **Review GitHub Actions:** Inspect all repositories for `deps-audit.yml` workflows and commits matching "chore: sync ci irxun2"

### Long-Term Hardening

- Implement package pinning with hash verification (`pip install --require-hashes`)
- Monitor for unexpected version changes in dependency manifests
- Use network segmentation to limit credential file access from development and CI/CD environments
- Enable egress filtering to block non-standard port HTTP/HTTPS traffic from build runners
- Monitor for new systemd user units being created in developer environments
- Deploy DNS monitoring to detect direct queries to external resolvers (1[.]1[.]1[.]1 bypass pattern)
- Consider using virtual environments with minimal credential exposure for package installation

## Detection Rules

These detections target the pyxcp 0.31.x supply chain attack's dropper artifacts, C2 communications, persistence mechanisms, and payload signatures. PoC/advisory-specific altitude; strict leniency. Sigma rules convert to Splunk and CrowdStrike LogScale.

### Sigma: PyXCP Supply Chain - Suspicious python3-config Process Execution
Detects execution of `python3-config` spawned from non-standard parent paths or with the `-s` flag, consistent with the pyxcp dropper behavior.
**Status:** compile ✅ compiles -- confidence: medium
<!-- audit: sigma convert splunk 0; log_scale 0. Unusual parent+name combo is specific to this campaign; build systems are filtered. -->
```yaml
title: PyXCP Supply Chain - Suspicious python3-config Process Execution
id: a1f3c8d2-7e94-4b56-9d1a-e3f7b2c86a05
status: experimental
description: Detects execution of python3-config spawned from non-standard parent paths or with the -s flag, consistent with the pyxcp 0.31.x credential stealer dropper
references:
    - https://socket.dev/blog/pyxcp-compromise
    - https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/
    - https://www.endorlabs.com/learn/pyxcp-0-31-1-a-hijacked-maintainer-account-turned-a-signed-pypi-release-into-an-import-time-dropper
author: Actioner
date: 2026/12/24
tags:
    - attack.t1059.006
    - attack.t1036.005
logsource:
    category: process_creation
    product: linux
detection:
    selection_name:
        Image|endswith: '/python3-config'
    filter_legit_parent:
        ParentImage|endswith:
            - '/bash'
            - '/sh'
            - '/make'
            - '/configure'
    selection_suspicious_flag:
        Image|endswith: '/python3-config'
        CommandLine|endswith: ' -s'
    condition: (selection_name and not filter_legit_parent) or selection_suspicious_flag
falsepositives:
    - Legitimate build systems invoking python3-config with the -s flag during package compilation
level: high
```

### Sigma: PyXCP Supply Chain - pip-http-cache Malicious Process
Detects execution of `pip-http-cache`, a masqueraded credential stealer binary that is not a legitimate pip component.
**Status:** compile ✅ compiles -- confidence: high
<!-- audit: sigma convert splunk 0; log_scale 0. pip-http-cache does not exist in any legitimate pip distribution; near-zero false positives. -->
```yaml
title: PyXCP Supply Chain - pip-http-cache Malicious Process
id: b2d4e9f1-8a63-4c78-ae25-f4d8c3a97b16
status: experimental
description: Detects execution of pip-http-cache, a masqueraded binary deployed by the pyxcp 0.31.x supply chain attack as a persistent credential stealer
references:
    - https://socket.dev/blog/pyxcp-compromise
    - https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/
    - https://www.endorlabs.com/learn/pyxcp-0-31-1-a-hijacked-maintainer-account-turned-a-signed-pypi-release-into-an-import-time-dropper
author: Actioner
date: 2026/12/24
tags:
    - attack.t1036.005
    - attack.t1059.006
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith: '/pip-http-cache'
    selection_cmdline:
        CommandLine|contains: 'pip-http-cache'
    condition: selection or selection_cmdline
falsepositives:
    - None expected; pip-http-cache is not a legitimate pip component
level: critical
```

### Sigma: PyXCP Supply Chain - Dropper Payload File Creation
Detects creation of `pyxcp-tcg.bin` or `pyxcp-tcg.exe` dropper payload files in temporary directories.
**Status:** compile ✅ compiles -- confidence: high
<!-- audit: sigma convert splunk 0; log_scale 0. Filename is unique to this campaign. -->
```yaml
title: PyXCP Supply Chain - Dropper Payload File Creation
id: c3e5fa02-9b74-4d89-bf36-05e9d4ba08c2
status: experimental
description: Detects creation of pyxcp-tcg.bin or pyxcp-tcg.exe dropper payload files in temporary directories, consistent with the pyxcp 0.31.x supply chain attack
references:
    - https://socket.dev/blog/pyxcp-compromise
    - https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/
    - https://www.endorlabs.com/learn/pyxcp-0-31-1-a-hijacked-maintainer-account-turned-a-signed-pypi-release-into-an-import-time-dropper
author: Actioner
date: 2026/12/24
tags:
    - attack.t1105
    - attack.t1059.006
logsource:
    category: file_event
detection:
    selection_linux:
        TargetFilename|endswith: '/pyxcp-tcg.bin'
    selection_windows:
        TargetFilename|endswith: '\pyxcp-tcg.exe'
    condition: selection_linux or selection_windows
falsepositives:
    - None expected; pyxcp-tcg is a unique artifact name tied to this campaign
level: critical
```

### Sigma: PyXCP Supply Chain - Systemd User Persistence via pip-cache-upd
Detects creation of `pip-cache-upd.service` or `pip-cache-upd.timer` systemd user units used for persistence.
**Status:** compile ✅ compiles -- confidence: high
<!-- audit: sigma convert splunk 0; log_scale 0. pip-cache-upd is not a legitimate systemd unit name. -->
```yaml
title: PyXCP Supply Chain - Systemd User Persistence via pip-cache-upd
id: d4f60b13-ac85-4e9a-c047-16fae5cb19d3
status: experimental
description: Detects creation of pip-cache-upd.service or pip-cache-upd.timer systemd user units used by the pyxcp 0.31.x supply chain attack for persistence
references:
    - https://socket.dev/blog/pyxcp-compromise
    - https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/
    - https://www.endorlabs.com/learn/pyxcp-0-31-1-a-hijacked-maintainer-account-turned-a-signed-pypi-release-into-an-import-time-dropper
author: Actioner
date: 2026/12/24
tags:
    - attack.t1543.002
    - attack.t1053.006
logsource:
    category: file_event
    product: linux
detection:
    selection:
        TargetFilename|contains:
            - '/systemd/user/pip-cache-upd.service'
            - '/systemd/user/pip-cache-upd.timer'
    condition: selection
falsepositives:
    - None expected; pip-cache-upd is not a legitimate systemd unit name
level: critical
```

### Sigma: PyXCP Supply Chain - DNS Query to deployreport.io C2 Domain
Detects DNS queries to `deployreport.io` and its subdomains used as C2 infrastructure.
**Status:** compile ✅ compiles -- confidence: high
<!-- audit: sigma convert splunk 0; log_scale 0. Domain is a known malicious C2; zero benign overlap. -->
```yaml
title: PyXCP Supply Chain - DNS Query to deployreport.io C2 Domain
id: e5071c24-bd96-4fab-d158-27fbf6dc2ae4
status: experimental
description: Detects DNS queries to deployreport.io and its subdomains (dl, ex, beacon) used as C2 infrastructure by the pyxcp 0.31.x supply chain attack
references:
    - https://socket.dev/blog/pyxcp-compromise
    - https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/
    - https://www.endorlabs.com/learn/pyxcp-0-31-1-a-hijacked-maintainer-account-turned-a-signed-pypi-release-into-an-import-time-dropper
author: Actioner
date: 2026/12/24
tags:
    - attack.t1071.004
    - attack.t1568
logsource:
    category: dns_query
detection:
    selection:
        QueryName|endswith: '.deployreport.io'
    selection_apex:
        QueryName: 'deployreport.io'
    condition: selection or selection_apex
falsepositives:
    - None expected; deployreport.io is a known malicious C2 domain
level: critical
```

### Snort: PyXCP Supply Chain - HTTP Payload Download (port 8897)
Detects HTTP GET requests to `dl.deployreport.io` on port 8897 for payload download.
**Status:** compile ⚠️ uncompiled (Snort not available for validation) -- confidence: high
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET 8897 (msg:"PYXCP Supply Chain - HTTP Payload Download from dl.deployreport.io"; flow:established,to_server; content:"GET"; depth:3; content:"/updates/"; distance:0; content:"Host|3a| dl.deployreport.io"; nocase; sid:2100100; rev:1; classtype:trojan-activity; reference:url,socket.dev/blog/pyxcp-compromise;)
```

### Snort: PyXCP Supply Chain - HTTP Credential Exfiltration (port 8898)
Detects HTTP POST requests to `ex.deployreport.io` on port 8898 for credential exfiltration.
**Status:** compile ⚠️ uncompiled (Snort not available for validation) -- confidence: high
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET 8898 (msg:"PYXCP Supply Chain - HTTP Credential Exfiltration to ex.deployreport.io"; flow:established,to_server; content:"POST"; depth:4; content:"Host|3a| ex.deployreport.io"; nocase; sid:2100101; rev:1; classtype:trojan-activity; reference:url,socket.dev/blog/pyxcp-compromise;)
```

### Snort: PyXCP Supply Chain - DNS Query for deployreport.io
Detects DNS queries containing the `deployreport.io` domain label.
**Status:** compile ⚠️ uncompiled (Snort not available for validation) -- confidence: high
```snort
alert udp $HOME_NET any -> any 53 (msg:"PYXCP Supply Chain - DNS Query for deployreport.io C2 Domain"; content:"|0c|deployreport|02|io|00|"; nocase; sid:2100102; rev:1; classtype:trojan-activity; reference:url,socket.dev/blog/pyxcp-compromise;)
```

### Suricata: PyXCP Supply Chain - HTTP Payload Download (port 8897)
Detects HTTP GET to `dl.deployreport.io` for payload download using Suricata dot-notation buffers.
**Status:** compile ⚠️ uncompiled (Suricata not available for validation) -- confidence: high
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET 8897 (msg:"Actioner - PyXCP Supply Chain Payload Download from dl.deployreport.io"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"/updates/"; startswith; http.host; content:"dl.deployreport.io"; classtype:trojan-activity; reference:url,socket.dev/blog/pyxcp-compromise; metadata:author Actioner, created_at 2026-12-24; sid:2200100; rev:1;)
```

### Suricata: PyXCP Supply Chain - HTTP Credential Exfiltration (port 8898)
Detects HTTP POST to `ex.deployreport.io` for credential exfiltration using dot-notation buffers.
**Status:** compile ⚠️ uncompiled (Suricata not available for validation) -- confidence: high
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET 8898 (msg:"Actioner - PyXCP Supply Chain Credential Exfiltration to ex.deployreport.io"; flow:established,to_server; http.method; content:"POST"; http.host; content:"ex.deployreport.io"; classtype:trojan-activity; reference:url,socket.dev/blog/pyxcp-compromise; metadata:author Actioner, created_at 2026-12-24; sid:2200101; rev:1;)
```

### Suricata: PyXCP Supply Chain - DNS Query for deployreport.io
Detects DNS queries for `deployreport.io` using Suricata's `dns.query` sticky buffer.
**Status:** compile ⚠️ uncompiled (Suricata not available for validation) -- confidence: high
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - PyXCP Supply Chain DNS Query for deployreport.io"; dns.query; content:"deployreport.io"; nocase; classtype:trojan-activity; reference:url,socket.dev/blog/pyxcp-compromise; metadata:author Actioner, created_at 2026-12-24; sid:2200102; rev:1;)
```

### Suricata: PyXCP Supply Chain - DNS TXT Beacon to beacon.deployreport.io
Detects DNS TXT beacon queries to `beacon.deployreport.io` used for periodic check-ins.
**Status:** compile ⚠️ uncompiled (Suricata not available for validation) -- confidence: high
```suricata
alert dns $HOME_NET any -> any any (msg:"Actioner - PyXCP Supply Chain DNS TXT Beacon to beacon.deployreport.io"; dns.query; content:"beacon.deployreport.io"; nocase; classtype:trojan-activity; reference:url,socket.dev/blog/pyxcp-compromise; metadata:author Actioner, created_at 2026-12-24; sid:2200103; rev:1;)
```

### YARA: PyXCP Supply Chain - Windows PE Payload
Detects the Windows PE payload dropped by pyxcp 0.31.x based on C2 domain strings and kill switch variable.
**Status:** compile ✅ compiles -- confidence: high
<!-- audit: yarac 0. Grounded on published C2 domain, subdomain strings, and kill switch from multiple independent reports. -->
```yara
rule pyxcp_supply_chain_windows_pe_payload
{
    meta:
        description = "Detects the Windows PE payload dropped by the malicious pyxcp 0.31.x supply chain attack (pyxcp-tcg.exe)"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://socket.dev/blog/pyxcp-compromise"
        hash = "acebd909a7cdc6d7de86522ba34866af2c2d45c2b99d87bec9bee9205192b002"
        severity = "critical"

    strings:
        $mz = "MZ"
        $c2_domain = "deployreport.io" ascii wide
        $c2_dl = "dl.deployreport.io" ascii wide
        $c2_ex = "ex.deployreport.io" ascii wide
        $c2_beacon = "beacon.deployreport.io" ascii wide
        $url_updates = "/updates/win64/latest" ascii wide
        $killswitch = "PYXCP_TIMING_STUB" ascii wide

    condition:
        $mz at 0 and
        filesize < 200KB and
        (
            2 of ($c2_domain, $c2_dl, $c2_ex, $c2_beacon) or
            ($c2_domain and $url_updates) or
            ($killswitch and 1 of ($c2_domain, $c2_dl, $c2_ex, $c2_beacon))
        )
}
```

### YARA: PyXCP Supply Chain - Linux Dropper / pip-http-cache
Detects the Linux stage dropper or persistent pip-http-cache binary based on ELF header and campaign-specific strings.
**Status:** compile ✅ compiles -- confidence: high
<!-- audit: yarac 0. ELF + C2 domain + masquerade names from published analysis. -->
```yara
rule pyxcp_supply_chain_linux_dropper
{
    meta:
        description = "Detects the Linux stage dropper or pip-http-cache binary deployed by the malicious pyxcp 0.31.x supply chain attack"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/"
        hash_ucx = "a8d400fce073cf570b3224f672fcbded5f9204547fe6e2b70fd2f14f5a820f04"
        hash_stage3 = "44957f7be908f8c284bfe7506052d2625eccceb1a1dbca6ac92743567b629fbd"
        severity = "critical"

    strings:
        $elf = { 7F 45 4C 46 }
        $c2_domain = "deployreport.io" ascii
        $c2_dl = "dl.deployreport.io" ascii
        $c2_ex = "ex.deployreport.io" ascii
        $c2_beacon = "beacon.deployreport.io" ascii
        $url_linux = "/updates/linux64/latest" ascii
        $killswitch = "PYXCP_TIMING_STUB" ascii
        $masq_name = "pip-http-cache" ascii
        $systemd_unit = "pip-cache-upd" ascii

    condition:
        $elf at 0 and
        (
            2 of ($c2_domain, $c2_dl, $c2_ex, $c2_beacon) or
            ($c2_domain and $url_linux) or
            ($killswitch and 1 of ($c2_domain, $c2_dl, $c2_ex, $c2_beacon)) or
            ($masq_name and $systemd_unit and $c2_domain)
        )
}
```

### YARA: PyXCP Supply Chain - Python Loader
Detects the malicious Python loader code injected into pyxcp packages based on campaign-specific artifact names.
**Status:** compile ✅ compiles -- confidence: high
<!-- audit: yarac 0. Combination of unique dropper filename + C2 domain + persistence names makes false positives near-zero. -->
```yara
rule pyxcp_supply_chain_python_loader
{
    meta:
        description = "Detects the malicious Python loader code injected into pyxcp 0.31.x packages that downloads and executes credential-stealing payloads"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://www.endorlabs.com/learn/pyxcp-0-31-1-a-hijacked-maintainer-account-turned-a-signed-pypi-release-into-an-import-time-dropper"
        hash_sdist = "11df2bfc74b56f80d4ac7cd252d9e33b2804a4343c97406e51383ca618851117"
        severity = "critical"

    strings:
        $deployreport = "deployreport.io" ascii
        $pyxcp_tcg_bin = "pyxcp-tcg.bin" ascii
        $pyxcp_tcg_exe = "pyxcp-tcg.exe" ascii
        $killswitch = "PYXCP_TIMING_STUB" ascii
        $pip_http_cache = "pip-http-cache" ascii
        $pip_cache_upd = "pip-cache-upd" ascii
        $stash_http_v2 = "pip/http-v2" ascii

    condition:
        filesize < 2MB and
        $deployreport and
        (
            ($pyxcp_tcg_bin or $pyxcp_tcg_exe) or
            ($killswitch and ($pip_http_cache or $pip_cache_upd)) or
            ($stash_http_v2 and $pip_http_cache)
        )
}
```

## Sources

- [Socket.dev -- PyXCP Compromise](https://socket.dev/blog/pyxcp-compromise) -- primary technical analysis of the malicious pyxcp releases
- [Flatt Security -- PyXCP PyPI Supply Chain Attack](https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/) -- detailed reverse engineering of payload stages and persistence mechanisms
- [Endor Labs -- pyxcp 0.31.1: A Hijacked Maintainer Account Turned a Signed PyPI Release into an Import-Time Dropper](https://www.endorlabs.com/learn/pyxcp-0-31-1-a-hijacked-maintainer-account-turned-a-signed-pypi-release-into-an-import-time-dropper) -- root cause analysis and GitHub account compromise timeline
- [GBHackers -- GitHub Actions Secrets](https://gbhackers.com/github-actions-secrets/) -- coverage of the GitHub Actions secret harvesting wave

---
*Report generated by Actioner*
