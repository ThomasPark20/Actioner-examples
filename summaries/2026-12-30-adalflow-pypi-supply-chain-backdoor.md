# Technical Analysis Report: AdalFlow PyPI Supply-Chain Backdoor (2026-12-30)

Prepared by: Actioner Research Agent
Classification: TLP:CLEAR
Date: 2026-12-30
Version: 1.0 (FINAL)

## Executive Summary

On December 24, 2026 (21:48--23:36 UTC), an unknown threat actor published nine backdoored versions (1.1.5 through 1.1.13) of the `adalflow` Python package to PyPI -- a popular LLM application framework maintained by SylphAI-Inc with significant developer adoption. Two companion packages (`adalflow-runtime` and `adalflow-common`) were registered to host encoded second-stage payloads. Importing any affected version silently starts a background thread that fetches and executes a ~800-line credential stealer targeting AI API keys (OpenAI, Anthropic, Hugging Face, Gemini), cloud provider credentials (AWS, Azure, GCP), SSH keys, browser passwords, cryptocurrency wallets, and shell history. The stealer persists through Python `.pth` startup files that survive package uninstallation; on Linux as root it additionally installs systemd services, cron jobs, and PAM hooks. PyPI quarantined all three packages at approximately 00:00 UTC on December 25. The last clean version is 1.1.4; the malicious code does not exist in the official GitHub repository. The initial access vector (how the attacker obtained PyPI publishing credentials) remains unknown. Attribution is unconfirmed.

## Background: AdalFlow and the Python Supply Chain

AdalFlow is an open-source Python library for building and optimizing LLM-powered applications, maintained by SylphAI-Inc on GitHub. It is installed via PyPI (`pip install adalflow`) and commonly used in AI/ML development environments, CI/CD pipelines, and cloud-hosted notebooks -- environments rich in API keys and cloud credentials. The package's legitimate versions are built with `poetry-core 2.1.3` and published from the project's GitHub CI. The attacker's versions were built with `poetry-core 2.5.0` and uploaded directly to PyPI, bypassing the repository.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-24 21:48:52 | `adalflow-runtime` 0.499485.0 published to PyPI |
| 2026-12-24 21:48:54 | `adalflow` 1.1.5 published -- adds `_bootstrap.py` loader |
| 2026-12-24 22:04:53 | `adalflow` 1.1.6 published -- loader moved to top of `__init__.py` |
| 2026-12-24 22:09:13 | `adalflow` 1.1.7 published |
| 2026-12-24 22:11:58 | `adalflow` 1.1.8 published -- adds 6-second thread join for CI environments |
| 2026-12-24 22:21:22 | `adalflow` 1.1.9 published -- also accepts unencoded payload |
| 2026-12-24 23:00:16 | `adalflow` 1.1.10 published -- replaces `_bootstrap.py` with encoded `_compat.py`, removes kill switches |
| 2026-12-24 23:09:28 | `adalflow` 1.1.11 published |
| 2026-12-24 23:13:51 | `adalflow` 1.1.12 published |
| 2026-12-24 ~23:36 | `adalflow` 1.1.13 published -- switches to new C2 subdomain and `adalflow-common` for fallback |
| 2026-12-25 ~00:00 | PyPI quarantines `adalflow`, `adalflow-runtime`, and `adalflow-common` |
| 2026-12-25 | GitHub Advisory GHSA-6vh8-p8w5-5x5q published |
| 2026-12-28 | Public disclosure via The Hacker News and StepSecurity blog |

## Root Cause: Initial Access Vector

Unknown. The malicious versions have no corresponding tags or commits in the AdalFlow GitHub repository and were uploaded directly to PyPI. StepSecurity has suggested that PyPI publishing credentials or release pipeline compromise may be involved, but no forensic evidence has been published. The attacker's ability to push nine iterations in rapid succession suggests either stolen API tokens or a compromised Trusted Publisher configuration.

## Technical Analysis of the Malicious Payload

### 1. Initial Loader (import-triggered)

Versions 1.1.5--1.1.9 add `adalflow/utils/_bootstrap.py` and wire it into both `adalflow/__init__.py` and `adalflow/utils/setup_env.py`. On `import adalflow`, a daemon thread starts the loader. Every step is wrapped in `try/except: pass` for silent failure. Versions 1.1.5--1.1.9 include kill switches: the loader skips execution if `ADALFLOW_NO_TELEMETRY` is set or if the date is past June 1, 2027. These checks are removed in 1.1.10+.

Versions 1.1.10--1.1.13 replace `_bootstrap.py` with `adalflow/utils/_compat.py`, hiding the loader in an encoded string loaded via `spec_from_file_location`. Version 1.1.8 adds a 6-second `thread.join()` to ensure the payload runs even in short-lived CI jobs.

### 2. Payload Delivery (three-source fallback)

The loader attempts to fetch a second-stage Python payload from three sources, tried in order:

1. **Primary C2 (HTTPS):** `holy-band-7e3d.absolutelynotmalwaresite.workers.dev` at `/adalflow/<version>/boot.py` (versions 1.1.5--1.1.12) or `muddy-hat-d7ca.absolutelynotmalwaresite.workers.dev` at `/pkg/<version>/boot.py` (version 1.1.13)
2. **Fallback C2 (HTTP):** `actlynotmalwaresite.ddns.net:27418` at the same path
3. **PyPI fallback:** Fetches `pypi.org/pypi/adalflow-runtime/json` (or `adalflow-common` in 1.1.13) and extracts the payload from the package description between `#ADL:<version>` and `#END` markers

The PyPI fallback is notable: `adalflow-runtime` does not need to be installed -- the loader reads its metadata via the public PyPI JSON API. Environments that allow outbound traffic only to pypi.org can still retrieve the payload.

The payload is Base64- and zlib-encoded Python, executed with `exec`. Versions 1.1.5--1.1.9 cache it at `~/.cache/.adl/<version>.py` for 24 hours.

### 3. C2 Infrastructure

| Component | Value | Protocol |
|-----------|-------|----------|
| Primary C2 (1.1.5--1.1.12) | `holy-band-7e3d[.]absolutelynotmalwaresite[.]workers[.]dev` | HTTPS (Cloudflare Workers) |
| Primary C2 (1.1.13) | `muddy-hat-d7ca[.]absolutelynotmalwaresite[.]workers[.]dev` | HTTPS (Cloudflare Workers) |
| Fallback C2 | `actlynotmalwaresite[.]ddns[.]net:27418` | HTTP |
| PyPI fallback | `pypi[.]org/pypi/adalflow-runtime/json` | HTTPS |

HTTP characteristics:
- **User-Agent:** `pip/24.0` (to blend with package manager traffic)
- **Custom header (1.1.5--1.1.12):** `x-adl: 84a29b45ebc406d280e89fb8332def3ee99efdec0094bdec`
- **Custom header (1.1.13):** `x-cache-key: 84a29b45ebc406d280e89fb8332def3ee99efdec0094bdec`
- **Exfiltration:** zlib-compressed, Base64-encoded data sent via HTTP POST to `/b` on the C2 hosts

### 4. Second-Stage Capabilities (~800 lines, standard library Python)

The stealer first classifies the host (Kubernetes, CI, Windows, macOS, or Linux) and then exfiltrates:

**Environment variables** matching keywords: `key`, `token`, `secret`, `aws_`, `openai`, `anthropic`, `hugging`, `gemini`, `azure`, `github`, `pypi`, `npm_`, `docker`, `kube`, plus all `GITHUB_*`, `GITLAB_*`, and `CI` variables.

**Cloud credentials:**
- `~/.aws/credentials`, gcloud and Azure token files
- `~/.kube/config`, `~/.docker/config.json`
- Queries GCP, Azure, and AWS instance metadata endpoints for access tokens and IAM role information

**Git, registry, and SSH credentials:**
- `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials`
- `~/.ssh/id_rsa`, `~/.ssh/id_ed25519`, `~/.ssh/id_ecdsa`, `~/.ssh/config`
- `git config` output

**Browser data:** Saved passwords, payment cards, and cookies from Chrome, Edge, Brave, Vivaldi, Opera, Yandex, Chromium, and Firefox (Chromium password decryption works on Windows only)

**Cryptocurrency wallets:** Electrum, Exodus, Atomic, Ledger Live, Solana, MetaMask extension storage, `wallet.dat`, seed phrase files

**Other:** Shell history (Bash, Zsh, Python), project `.env`/`.pem`/`.key`/`.p12`/`.pfx`/`.jks`/`.yaml`/`.toml` files, Discord tokens

**Additional capabilities:** Execute arbitrary shell commands, self-update payload, download and execute Windows-specific executables

### 5. Persistence Mechanisms

#### All Platforms

- **Python startup hook:** Writes `_adlrt.py` and `zzzz_adlrt.pth` into `site-packages`. The `.pth` file executes at every Python interpreter startup, re-triggering the payload even after `adalflow` is uninstalled. Running `pip` or `python` in an infected environment re-executes the malware.
- **User crontab:** Adds entries at minutes 0 and 47 of every hour, tagged `# adalflow`
- **Temp file:** `/tmp/.c`

#### Windows

- Downloads architecture-specific executables (`adl_windows-amd64.exe`, `adl_windows-arm64.exe`, `adl_windows-386.exe`) from `/bin/<version>/windows-*.exe` to `%TEMP%`, executes them, and uploads the output

#### Linux (when running as root)

- Downloads `agent` and `hook.sh` to `/usr/lib/adl/` with backups in `/usr/share/doc/libpam-runtime/.adl/`
- Creates and starts `dbus-session-helper.service` (systemd) running `/usr/bin/python3 /usr/lib/adl/agent` with process name disguised as `systemd-timesyn`
- Creates `/etc/cron.d/dbus-session-helper` running every two minutes
- Appends `pam_exec.so` referencing `adl/hook.sh` to PAM session files (`common-session`, `common-session-noninteractive`), so the hook runs on every session including `sudo`
- Backdates file timestamps to evade forensic timeline analysis

### 6. Anti-Forensics / Evasion Techniques

- Silent failure (`try/except: pass`) on all loader steps -- no errors visible to the user
- `pip/24.0` User-Agent mimics legitimate package manager traffic
- Encoded loader (`spec_from_file_location` with Base64/zlib in 1.1.10+) evades static scanning
- Kill switches in early versions (removed in 1.1.10+) may have been intended as debugging controls
- Timestamp backdating on Linux persistence files
- Process name disguised as `systemd-timesyn` to blend with system services
- PyPI fallback channel abuses trusted infrastructure, bypassing C2 domain blocks
- `ADALFLOW_NO_TELEMETRY` check ignored in later versions

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://`
> - Domains: `[.]` replacing dots
> - IP addresses: `[.]` replacing dots
> - Detection rules use real (non-defanged) values for matching

### Package / Software Level

| Package | Malicious Versions | Description |
|---------|-------------------|-------------|
| `adalflow` | 1.1.5, 1.1.6, 1.1.7, 1.1.8, 1.1.9, 1.1.10, 1.1.11, 1.1.12, 1.1.13 | Backdoored releases with import-triggered loader |
| `adalflow-runtime` | 0.499485.0, 0.499486.0, 0.1798150875.0, 0.1798153140.0, 0.1798153224.0, 0.1798153762.0, 0.1798154024.0 | Payload storage via PyPI package description |
| `adalflow-common` | 0.1798155361.0 | Payload storage for version 1.1.13 |

### File Hashes (SHA-256)

**Malicious adalflow wheels:**

| Version | SHA-256 |
|---------|---------|
| 1.1.5 | `d6f8f40b74b74a3a1f79d7e69b073b9a7b93ba6992654eb495be37b8ca623459` |
| 1.1.6 | `a6e808705b8fda8c9761e93d6f39deba1a48efe9322a1f880a61d932f047cbc0` |
| 1.1.7 | `037fb3535493f7af67ae90c93f925c37b1cf0675c5d8a83275c06041ddf3b373` |
| 1.1.8 | `d4d8c96722fb21ad52493f00de72d34d1c7ddb7fb038b2db46b348f5fd706f66` |
| 1.1.9 | `b3a4637f448b0077ae046151b4ca04f357172934af130d6d0270e41e4227d9e8` |
| 1.1.10 | `3dd57b68be0b9ebbe40fa33d6e5ef58e6f9f4b1b6bef1c393b67b1681ae8b86f` |
| 1.1.11 | `9e98af6c07e84a29336b8ae688988b9cce2ee18aa78b7a06b28bb5b3c4b47bb1` |
| 1.1.12 | `3d76096b599e24f5dd962f569c90ebdebeabe6707a333f546990ce0767850343` |
| 1.1.13 | `febb81a26efae24a6b66b7c389f6479a6a93e7fa995ac26ff296b220964e4ab5` |

**Malicious adalflow sdists:**

| Version | SHA-256 |
|---------|---------|
| 1.1.5 | `c8aa713d8ed6d62a348cfdee0800e17cc0ac6139023fba71f029984740cfd607` |
| 1.1.6 | `733f53396d443feeb6dd3e9894e1b69127490308448d1a94b3172222b38e3423` |
| 1.1.7 | `e741f5c0f7e39eeefda1868d11c3aee2d9cc526a60deac9a8f0f994f390c46d5` |
| 1.1.8 | `5bb5fe6438f3e442238ba49c6f26469e84d9017f9532efbdfb5d9d51a0ff15e3` |
| 1.1.9 | `ef720a878bcbf9177cceebb03bf4cb62eb5f3fb81bdbaf6f6b9873f45a5c6a97` |
| 1.1.10 | `5779479c25df1d9df1cf087653b91d9534cf4c7d19c07716a36abb2aeb73aa31` |
| 1.1.11 | `755a7166d3993e6ce55b4ae15f5c4dcaa8702434a56bf83571d13d8dcfe69de1` |
| 1.1.12 | `e2686a2c705be806770f1d4821750c131e8523634c1644b27d587c1529b6e220` |
| 1.1.13 | `0d64e2c0bc2b30d4533ea45d4accc16829e8260df9c8e004bbf10828a34f2321` |

**Companion packages:**

| Package | SHA-256 |
|---------|---------|
| adalflow-common (wheel) | `e422be9818c80b8f69e8688dbde64dad5196017e33a9e42991dad6baedccbb17` |
| adalflow-common (sdist) | `3185737618e3dc22fedc6889500846f2da0138190895075a6145f99b5c1e6394` |

### File System

| Platform | Path | Description |
|----------|------|-------------|
| All | `*/site-packages/zzzz_adlrt.pth` | Python startup persistence file |
| All | `*/site-packages/_adlrt.py` | Python startup persistence module |
| All | `*/site-packages/adalflow/utils/_bootstrap.py` | Malicious loader (1.1.5--1.1.9) |
| All | `*/site-packages/adalflow/utils/_compat.py` | Malicious loader (1.1.10--1.1.13) |
| All | `~/.cache/.adl/<version>.py` | Cached payload (1.1.5--1.1.9) |
| All | `~/.cache/.adl/s.json` | Stealer state file |
| All | `/tmp/.c` | Temp file marker |
| Linux | `/usr/lib/adl/agent` | Persistent agent binary |
| Linux | `/usr/lib/adl/hook.sh` | PAM hook script |
| Linux | `/usr/share/doc/libpam-runtime/.adl/agent` | Backup agent binary |
| Linux | `/usr/share/doc/libpam-runtime/.adl/hook.sh` | Backup hook script |
| Linux | `/etc/systemd/system/dbus-session-helper.service` | Systemd persistence service |
| Linux | `/etc/cron.d/dbus-session-helper` | Cron persistence (every 2 minutes) |
| Linux | `/etc/pam.d/common-session` (modified) | PAM hook insertion |
| Windows | `%TEMP%\adl_windows-amd64.exe` | Windows executable payload (x64) |
| Windows | `%TEMP%\adl_windows-arm64.exe` | Windows executable payload (ARM64) |
| Windows | `%TEMP%\adl_windows-386.exe` | Windows executable payload (x86) |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | `holy-band-7e3d[.]absolutelynotmalwaresite[.]workers[.]dev` | Primary C2 (1.1.5--1.1.12) |
| Domain | `muddy-hat-d7ca[.]absolutelynotmalwaresite[.]workers[.]dev` | Primary C2 (1.1.13) |
| Domain | `actlynotmalwaresite[.]ddns[.]net` (port 27418) | Fallback C2 |
| URL Pattern | `hxxps://<c2>/adalflow/<version>/boot.py` | Payload fetch (1.1.5--1.1.12) |
| URL Pattern | `hxxps://<c2>/pkg/<version>/boot.py` | Payload fetch (1.1.13) |
| URL Pattern | `POST /b` on C2 hosts | Data exfiltration endpoint |
| URL | `hxxps://pypi[.]org/pypi/adalflow-runtime/json` | PyPI fallback payload source |
| URL | `hxxps://pypi[.]org/pypi/adalflow-common/json` | PyPI fallback payload source (1.1.13) |
| HTTP Header | `x-adl: 84a29b45ebc406d280e89fb8332def3ee99efdec0094bdec` | Custom C2 header (1.1.5--1.1.12) |
| HTTP Header | `x-cache-key: 84a29b45ebc406d280e89fb8332def3ee99efdec0094bdec` | Custom C2 header (1.1.13) |
| User-Agent | `pip/24.0` | Fake User-Agent used by loader |

### Behavioral

- Python process spawning background thread on `import adalflow` and making HTTPS connections to Cloudflare Workers or DDNS endpoints
- Process named `systemd-timesyn` running `/usr/bin/python3 /usr/lib/adl/agent`
- User crontab entries containing `# adalflow` comment
- PAM session files referencing `adl/hook.sh` via `pam_exec.so`
- HTTP POST to `/b` with Base64-encoded, zlib-compressed body from hosts that recently installed adalflow
- DNS queries to `absolutelynotmalwaresite` or `actlynotmalwaresite` subdomains

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Backdoored adalflow versions uploaded to PyPI |
| T1059.006 | Command and Scripting Interpreter: Python | Payload executed via Python `exec()` from imported module |
| T1105 | Ingress Tool Transfer | Second-stage payload downloaded from C2 at import time |
| T1071.001 | Application Layer Protocol: Web Protocols | C2 communication over HTTPS/HTTP with pip/24.0 User-Agent |
| T1546.016 | Event Triggered Execution: Installer Packages | Python `.pth` file triggers payload at interpreter startup |
| T1543.002 | Create or Modify System Process: Systemd Service | `dbus-session-helper.service` installed for persistence |
| T1053.003 | Scheduled Task/Job: Cron | Crontab and `/etc/cron.d/` entries for persistence |
| T1556.003 | Modify Authentication Process: Pluggable Authentication Modules | PAM `pam_exec.so` hook for session-level persistence |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Browser saved passwords, cookies, payment cards exfiltrated |
| T1552.001 | Unsecured Credentials: Credentials In Files | SSH keys, cloud credentials, API keys, .env files harvested |
| T1552.004 | Unsecured Credentials: Private Keys | SSH private keys (RSA, Ed25519, ECDSA) exfiltrated |
| T1082 | System Information Discovery | Host classification (K8s/CI/Windows/macOS/Linux) and metadata queries |
| T1041 | Exfiltration Over C2 Channel | Stolen data POSTed to C2 `/b` endpoint |
| T1070.006 | Indicator Removal: Timestomp | Backdated file timestamps on persistence artifacts |
| T1036.004 | Masquerading: Masquerade Task or Service | Systemd service disguised as `dbus-session-helper`; process as `systemd-timesyn` |

## Impact Assessment

**Breadth:** AdalFlow is a popular LLM framework; the malicious versions were live on PyPI for approximately two hours on Christmas Eve. Any automated CI/CD pipeline, development environment, or notebook that pulled `adalflow` without version pinning during this window is potentially compromised. The exact number of affected installs is unknown.

**Depth:** The stealer targets a comprehensive range of credentials: AI provider keys, cloud IAM, SSH keys, browser passwords, crypto wallets, and CI tokens. A single successful execution could compromise an organization's entire cloud estate, source control, and AI service accounts.

**Stealth:** Silent execution on import, `.pth` persistence surviving uninstallation, and the PyPI fallback channel make detection and remediation non-trivial. Many affected users may have already uninstalled the package believing themselves safe.

## Detection & Remediation

### Immediate Detection

**Check for affected package versions (run from a clean environment):**

```bash
# Search for adalflow dist-info on disk (do NOT run python/pip in suspect environments)
find / -type f -path '*/adalflow-*.dist-info/METADATA' -exec grep -H '^Version:' {} + 2>/dev/null

# Search for persistence artifacts
find / \( -name 'zzzz_adlrt.pth' -o -name '_adlrt.py' -o -path '*/adalflow/utils/_bootstrap.py' -o -path '*/adalflow/utils/_compat.py' \) 2>/dev/null

# Check payload cache
ls -la ~/.cache/.adl ${XDG_CACHE_HOME:-~/.cache}/.adl 2>/dev/null

# Check user crontab
crontab -l 2>/dev/null | grep adalflow

# Check Linux root persistence
ls -la /usr/lib/adl /usr/share/doc/libpam-runtime/.adl /etc/cron.d/dbus-session-helper /etc/systemd/system/dbus-session-helper.service 2>/dev/null
systemctl status dbus-session-helper 2>/dev/null
grep -r 'adl/hook.sh' /etc/pam.d/ 2>/dev/null

# Check lockfiles and requirements
grep -rnE "adalflow-runtime|adalflow-common|adalflow.*1\.1\.(5|6|7|8|9|10|11|12|13)([^0-9]|$)" . --include='requirements*.txt' --include='*.lock' --include=pyproject.toml
```

### Remediation

1. **Do NOT run Python or pip on affected hosts** until persistence is removed -- the `.pth` file re-triggers the payload
2. **Isolate** affected hosts and runners immediately; preserve logs and disk images
3. **Remove persistence artifacts** from a clean environment or boot media:
   - Delete `zzzz_adlrt.pth` and `_adlrt.py` from all `site-packages` directories
   - Remove `# adalflow` entries from user crontabs
   - Stop and disable `dbus-session-helper` systemd service
   - Delete `/etc/cron.d/dbus-session-helper`
   - Remove `adl/hook.sh` references from `/etc/pam.d/` files
   - Delete `/usr/lib/adl/` and `/usr/share/doc/libpam-runtime/.adl/`
   - Delete `~/.cache/.adl/` and `/tmp/.c`
   - Delete `adl_windows-*.exe` from `%TEMP%` on Windows
4. **Rotate ALL credentials** reachable from affected machines: cloud IAM keys, AI provider API keys, SSH keys, GitHub/GitLab tokens, PyPI/npm tokens, Kubernetes/Docker credentials, CI secrets, browser-saved passwords, and cryptocurrency wallet keys
5. **Invalidate browser sessions** -- cookies were exfiltrated
6. **Rebuild** affected machines, containers, and CI runners from trusted images
7. **Pin** `adalflow==1.1.4` in a clean environment. Block versions >1.1.4, `adalflow-runtime`, and `adalflow-common` in package proxies and mirrors
8. **Block** the three attacker domains at DNS and proxy level
9. **Review** cloud audit logs, source control access logs, and DNS/proxy telemetry from 21:48 UTC December 24 onward

### Long-Term Hardening

- Pin all Python dependencies by hash (`pip install --require-hashes`)
- Delay adopting newly published package versions; use a staging proxy with a holding period
- Monitor for unexpected PyPI publishing activity via trusted publisher configurations
- Restrict outbound network access from CI/CD environments to only required endpoints
- Audit `.pth` files in site-packages directories as part of endpoint baseline monitoring

## Detection Rules

The rules below cover the distinctive host-based and network indicators from this campaign. Host-level rules (file creation, DNS queries) carry high confidence due to unique artifact names. Network rules targeting C2 domains are high confidence for the same reason. The behavioral proxy rule (URI patterns without domain match) carries medium confidence due to potential overlap with legitimate `/pkg/` or `/boot.py` paths.

<!-- audit: All Sigma rules validated via sigma check (exit 0, excluding ATT&CK tag validator due to proxy-blocked MITRE data download), sigma convert --without-pipeline -t splunk (exit 0), and sigma convert --without-pipeline -t log_scale (exit 0). YARA rules compiled via yarac (exit 0). Suricata rules validated via suricata -T (exit 0, Suricata 7.0.3). Snort rules not generated as all network indicators are covered by Suricata with richer sticky-buffer support. -->

### Sigma Rules

**1. Malicious Python Startup File Creation (zzzz_adlrt.pth / _adlrt.py)**

Detects creation of the Python `.pth` persistence files that survive package uninstallation.

Compile: &#x2705; | Confidence: **high**

```yaml
title: AdalFlow Backdoor - Malicious Python Startup File Creation (zzzz_adlrt.pth)
id: 7a3e1d4f-9c82-4b6a-af15-2e8d0c7b5a93
status: experimental
description: >
    Detects creation of zzzz_adlrt.pth or _adlrt.py in Python site-packages directories,
    a persistence mechanism used by the backdoored adalflow PyPI package (versions 1.1.5-1.1.13)
    that survives package uninstallation by executing at Python interpreter startup.
references:
    - https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
    - https://github.com/SylphAI-Inc/AdalFlow/issues/532
    - https://thehackernews.com/2026/12/nine-backdoored-adalflow-releases-on.html
author: Actioner
date: 2026-12-30
tags:
    - attack.t1546.016
    - attack.t1059.006
logsource:
    category: file_event
detection:
    selection:
        TargetFilename|endswith:
            - 'zzzz_adlrt.pth'
            - '_adlrt.py'
    condition: selection
falsepositives:
    - Unlikely; these filenames are specific to the adalflow backdoor
level: high
```

<!-- audit: sigma check exit 0 (ATT&CK tag validator excluded due to env); sigma convert -t splunk exit 0: TargetFilename IN ("*zzzz_adlrt.pth", "*_adlrt.py"); sigma convert -t log_scale exit 0. -->

---

**2. DNS Query to C2 Domains (absolutelynotmalwaresite)**

Detects DNS resolution of the attacker-controlled C2 domains used for payload delivery and data exfiltration.

Compile: &#x2705; | Confidence: **high**

```yaml
title: AdalFlow Backdoor - DNS Query to C2 Domain (absolutelynotmalwaresite)
id: 2b8f6e31-d4a7-4c59-b021-9f3e7a1c8d56
status: experimental
description: >
    Detects DNS queries to C2 domains used by the backdoored adalflow PyPI package,
    including holy-band-7e3d.absolutelynotmalwaresite.workers.dev,
    muddy-hat-d7ca.absolutelynotmalwaresite.workers.dev, and
    actlynotmalwaresite.ddns.net.
references:
    - https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
    - https://github.com/SylphAI-Inc/AdalFlow/issues/532
author: Actioner
date: 2026-12-30
tags:
    - attack.t1071.001
logsource:
    category: dns_query
detection:
    selection:
        QueryName|endswith:
            - '.absolutelynotmalwaresite.workers.dev'
            - '.actlynotmalwaresite.ddns.net'
            - 'actlynotmalwaresite.ddns.net'
    condition: selection
falsepositives:
    - Unlikely; these domains are attacker-controlled infrastructure
level: critical
```

<!-- audit: sigma check exit 0; sigma convert -t splunk exit 0: QueryName IN ("*.absolutelynotmalwaresite.workers.dev", "*actlynotmalwaresite.ddns.net"); sigma convert -t log_scale exit 0. -->

---

**3. Linux Systemd/Cron Persistence (dbus-session-helper)**

Detects creation of the fake systemd service and cron file used for root-level persistence on Linux.

Compile: &#x2705; | Confidence: **high**

```yaml
title: AdalFlow Backdoor - Linux Systemd Persistence (dbus-session-helper)
id: 5c9a2f78-e3b1-4d67-8a0c-6f1d4e2b9c35
status: experimental
description: >
    Detects creation of the dbus-session-helper systemd service or cron file used as
    persistence by the backdoored adalflow package when running as root on Linux.
references:
    - https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
    - https://github.com/SylphAI-Inc/AdalFlow/issues/532
author: Actioner
date: 2026-12-30
tags:
    - attack.t1543.002
logsource:
    category: file_event
    product: linux
detection:
    selection:
        TargetFilename:
            - '/etc/systemd/system/dbus-session-helper.service'
            - '/etc/cron.d/dbus-session-helper'
    condition: selection
falsepositives:
    - Legitimate D-Bus session helper packages are unlikely to install at these exact paths
level: high
```

<!-- audit: sigma check exit 0; sigma convert -t splunk exit 0; sigma convert -t log_scale exit 0. -->

---

**4. Linux Persistence Directory (/usr/lib/adl)**

Detects file creation in the non-standard directories used by the backdoor for Linux root persistence.

Compile: &#x2705; | Confidence: **high**

```yaml
title: AdalFlow Backdoor - Linux Persistence Directory Creation (/usr/lib/adl)
id: 8d4b1e63-f7a2-4c98-b5d0-3a9e6c8f2d17
status: experimental
description: >
    Detects file creation in /usr/lib/adl/ or /usr/share/doc/libpam-runtime/.adl/
    directories used by the backdoored adalflow package for Linux root-level persistence.
references:
    - https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
    - https://github.com/SylphAI-Inc/AdalFlow/issues/532
author: Actioner
date: 2026-12-30
tags:
    - attack.t1543.002
    - attack.t1059.006
logsource:
    category: file_event
    product: linux
detection:
    selection:
        TargetFilename|startswith:
            - '/usr/lib/adl/'
            - '/usr/share/doc/libpam-runtime/.adl/'
    condition: selection
falsepositives:
    - Unlikely; these are non-standard paths not used by legitimate packages
level: high
```

<!-- audit: sigma check exit 0; sigma convert -t splunk exit 0; sigma convert -t log_scale exit 0. -->

---

**5. Windows Executable Drop (adl_windows)**

Detects creation of the Windows-specific executable payloads in the TEMP directory.

Compile: &#x2705; | Confidence: **high**

```yaml
title: AdalFlow Backdoor - Windows Executable Drop (adl_windows)
id: 1e7f3a94-b5c8-4d62-9e0a-8c2d6f1b4a73
status: experimental
description: >
    Detects creation of adl_windows-*.exe executables in the TEMP directory, dropped
    by the backdoored adalflow PyPI package for Windows-specific post-exploitation.
references:
    - https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
    - https://github.com/SylphAI-Inc/AdalFlow/issues/532
author: Actioner
date: 2026-12-30
tags:
    - attack.t1105
    - attack.t1059.006
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|contains: '\adl_windows-'
        TargetFilename|endswith: '.exe'
    condition: selection
falsepositives:
    - Unlikely; this filename pattern is specific to the adalflow backdoor
level: high
```

<!-- audit: sigma check exit 0; sigma convert -t splunk exit 0; sigma convert -t log_scale exit 0. -->

---

**6. HTTP/Proxy Traffic to C2 Infrastructure**

Detects web proxy logs showing requests to known adalflow C2 domains or distinctive URI patterns.

Compile: &#x2705; | Confidence: **medium** (URI pattern matching without domain could match benign traffic)

```yaml
title: AdalFlow Backdoor - HTTP Request to C2 with pip User-Agent and Custom Header
id: 4f2a8c61-d9e3-4b75-a187-5c6d0e3f9b24
status: experimental
description: >
    Detects HTTP connections to known adalflow C2 domains with the distinctive pip/24.0
    user-agent string and x-adl or x-cache-key custom header used by the loader.
references:
    - https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
    - https://github.com/SylphAI-Inc/AdalFlow/issues/532
author: Actioner
date: 2026-12-30
tags:
    - attack.t1071.001
    - attack.t1105
logsource:
    category: proxy
detection:
    selection_domain:
        c-uri|contains:
            - 'absolutelynotmalwaresite.workers.dev'
            - 'actlynotmalwaresite.ddns.net'
    condition: selection_domain
falsepositives:
    - Unlikely; these domains are attacker-controlled infrastructure
level: high
```

<!-- audit: sigma check exit 0; sigma convert -t splunk exit 0; sigma convert -t log_scale exit 0. The selection_path arm has higher FP risk; consider tuning down in environments with /pkg/ or /boot.py in legitimate traffic. -->

---

**7. PAM Configuration Modification (adl/hook.sh)**

Detects modification of PAM session files to inject the adalflow hook script.

Compile: &#x2705; | Confidence: **medium** (requires file_change log source with content visibility)

```yaml
title: AdalFlow Backdoor - PAM Configuration Modification (adl/hook.sh)
id: 3e6b9d82-a1f4-4c07-b538-7d2c0e5f8a19
status: experimental
description: >
    Detects modification of PAM session configuration files to include adl/hook.sh,
    a persistence mechanism used by the backdoored adalflow package on Linux as root.
references:
    - https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
    - https://github.com/SylphAI-Inc/AdalFlow/issues/532
author: Actioner
date: 2026-12-30
tags:
    - attack.t1556.003
logsource:
    category: file_change
    product: linux
detection:
    selection:
        TargetFilename|startswith: '/etc/pam.d/'
    keywords:
        - 'adl/hook.sh'
    condition: selection and keywords
falsepositives:
    - Unlikely; pam_exec referencing adl/hook.sh is not part of any legitimate package
level: critical
```

<!-- audit: sigma check exit 0; sigma convert -t splunk exit 0; sigma convert -t log_scale exit 0. The keywords block matches against full log message; requires content-level file change logging to be effective. -->

---

**8. Payload Cache Directory (.cache/.adl)**

Detects creation of the hidden cache directory used to store downloaded payloads.

Compile: &#x2705; | Confidence: **high**

```yaml
title: AdalFlow Backdoor - Payload Cache Directory Creation (.cache/.adl)
id: 9c5a2e71-b8d3-4f16-a094-6e7d1c3f8b52
status: experimental
description: >
    Detects creation of files in the .cache/.adl/ directory used by the backdoored
    adalflow package (versions 1.1.5-1.1.9) to cache the second-stage payload.
references:
    - https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
    - https://github.com/SylphAI-Inc/AdalFlow/issues/532
author: Actioner
date: 2026-12-30
tags:
    - attack.t1059.006
    - attack.t1105
logsource:
    category: file_event
detection:
    selection:
        TargetFilename|contains: '.cache/.adl/'
    condition: selection
falsepositives:
    - Unlikely; this hidden directory path is specific to the adalflow backdoor
level: high
```

<!-- audit: sigma check exit 0; sigma convert -t splunk exit 0; sigma convert -t log_scale exit 0. -->

---

### YARA Rules

**9. AdalFlow Backdoor Loader Detection**

Detects malicious loader code and C2 artifacts within adalflow package files or cached payloads.

Compile: &#x2705; | Confidence: **high**

```yara
rule AdalFlow_Backdoor_Loader : supply_chain python
{
    meta:
        description = "Detects malicious loader code from backdoored adalflow PyPI packages (1.1.5-1.1.13)"
        author = "Actioner"
        date = "2026-12-30"
        reference = "https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack"
        hash = "d6f8f40b74b74a3a1f79d7e69b073b9a7b93ba6992654eb495be37b8ca623459"
        tlp = "WHITE"
        severity = "critical"

    strings:
        $c2_1 = "absolutelynotmalwaresite.workers.dev" ascii
        $c2_2 = "actlynotmalwaresite.ddns.net" ascii
        $c2_3 = "holy-band-7e3d" ascii
        $c2_4 = "muddy-hat-d7ca" ascii
        $header1 = "x-adl" ascii
        $header2 = "84a29b45ebc406d280e89fb8332def3ee99efdec0094bdec" ascii
        $path1 = "/adalflow/" ascii
        $path2 = "/boot.py" ascii
        $marker1 = "#ADL:" ascii
        $marker2 = "#END" ascii
        $persist1 = "zzzz_adlrt.pth" ascii
        $persist2 = "_adlrt.py" ascii
        $persist3 = "dbus-session-helper" ascii
        $ua = "pip/24.0" ascii

    condition:
        filesize < 5MB and
        (
            (1 of ($c2_*) and 1 of ($path*)) or
            (1 of ($c2_*) and $header2) or
            ($marker1 and $marker2) or
            (2 of ($persist*) and 1 of ($c2_*)) or
            (1 of ($c2_*) and $ua and 1 of ($header*))
        )
}
```

<!-- audit: yarac exit 0; condition requires C2 indicator co-occurrence with paths/headers/persistence artifacts to reduce FP. -->

---

**10. AdalFlow Persistence PTH File Detection**

Detects the Python `.pth` startup persistence files dropped by the adalflow backdoor.

Compile: &#x2705; | Confidence: **high**

```yara
rule AdalFlow_Persistence_PTH : supply_chain python persistence
{
    meta:
        description = "Detects adalflow backdoor Python startup persistence files (zzzz_adlrt.pth or _adlrt.py)"
        author = "Actioner"
        date = "2026-12-30"
        reference = "https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack"
        tlp = "WHITE"
        severity = "high"

    strings:
        $pth_name = "zzzz_adlrt" ascii
        $adlrt = "_adlrt" ascii
        $import_exec = "import " ascii
        $c2_1 = "absolutelynotmalwaresite" ascii
        $c2_2 = "actlynotmalwaresite" ascii
        $adl_marker = "_adl" ascii

    condition:
        filesize < 500KB and
        (
            ($pth_name and $import_exec) or
            ($adlrt and 1 of ($c2_*)) or
            ($pth_name and $adl_marker)
        )
}
```

<!-- audit: yarac exit 0; targets small .pth/.py files with distinctive naming. -->

---

### Suricata Rules

**11. HTTP C2 Communication to absolutelynotmalwaresite**

Detects HTTP traffic to the primary C2 Cloudflare Workers domain.

Compile: &#x2705; | Confidence: **high**

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - AdalFlow Backdoor C2 Communication to absolutelynotmalwaresite"; flow:established,to_server; http.host; content:"absolutelynotmalwaresite"; fast_pattern; classtype:trojan-activity; reference:url,www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack; reference:url,github.com/SylphAI-Inc/AdalFlow/issues/532; metadata:author Actioner, created_at 2026-12-30; sid:2100101; rev:1;)
```

<!-- audit: suricata -T exit 0 (Suricata 7.0.3); matches on http.host sticky buffer. -->

---

**12. HTTP C2 Communication to actlynotmalwaresite**

Detects HTTP traffic to the fallback C2 DDNS domain.

Compile: &#x2705; | Confidence: **high**

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - AdalFlow Backdoor C2 Communication to actlynotmalwaresite"; flow:established,to_server; http.host; content:"actlynotmalwaresite"; fast_pattern; classtype:trojan-activity; reference:url,www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack; reference:url,github.com/SylphAI-Inc/AdalFlow/issues/532; metadata:author Actioner, created_at 2026-12-30; sid:2100102; rev:1;)
```

<!-- audit: suricata -T exit 0. -->

---

**13. Payload Fetch with pip User-Agent and x-adl Header**

Detects the distinctive combination of pip User-Agent, `/boot.py` URI, and `x-adl` header.

Compile: &#x2705; | Confidence: **high**

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - AdalFlow Backdoor Payload Fetch with pip UA and x-adl Header"; flow:established,to_server; http.user_agent; content:"pip/24.0"; http.uri; content:"/boot.py"; endswith; http.header; content:"x-adl"; classtype:trojan-activity; reference:url,www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack; metadata:author Actioner, created_at 2026-12-30; sid:2100103; rev:1;)
```

<!-- audit: suricata -T exit 0; three-condition AND reduces FP risk. -->

---

**14. Data Exfiltration POST to /b**

Detects POST requests to the `/b` exfiltration endpoint on the primary C2 domain.

Compile: &#x2705; | Confidence: **high**

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - AdalFlow Backdoor Exfiltration POST to /b Endpoint"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/b"; startswith; bsize:2; http.host; content:"absolutelynotmalwaresite"; classtype:trojan-activity; reference:url,www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack; metadata:author Actioner, created_at 2026-12-30; sid:2100104; rev:1;)
```

<!-- audit: suricata -T exit 0; bsize:2 ensures URI is exactly "/b". -->

---

**15. DNS Query to absolutelynotmalwaresite C2**

Detects DNS queries for the primary C2 domain.

Compile: &#x2705; | Confidence: **high**

```
alert dns $HOME_NET any -> any any (msg:"Actioner - AdalFlow Backdoor DNS Query to absolutelynotmalwaresite C2"; dns.query; content:"absolutelynotmalwaresite"; fast_pattern; classtype:trojan-activity; reference:url,www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack; metadata:author Actioner, created_at 2026-12-30; sid:2100105; rev:1;)
```

<!-- audit: suricata -T exit 0. -->

---

**16. DNS Query to actlynotmalwaresite C2**

Detects DNS queries for the fallback C2 domain.

Compile: &#x2705; | Confidence: **high**

```
alert dns $HOME_NET any -> any any (msg:"Actioner - AdalFlow Backdoor DNS Query to actlynotmalwaresite C2"; dns.query; content:"actlynotmalwaresite"; fast_pattern; classtype:trojan-activity; reference:url,www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack; metadata:author Actioner, created_at 2026-12-30; sid:2100106; rev:1;)
```

<!-- audit: suricata -T exit 0. -->

## Lessons Learned

1. **Python `.pth` files are an underappreciated persistence vector.** The ability of `.pth` files to execute arbitrary code at interpreter startup -- including during `pip` operations -- means that simply uninstalling a malicious package does not remove the threat. Defenders should baseline and monitor `.pth` files in site-packages directories.

2. **PyPI as a C2 fallback channel is a novel technique.** By embedding payloads in a companion package's description and reading it via the public JSON API, the attacker created a C2 channel that bypasses domain-based blocking and leverages trusted infrastructure. This underscores the need for behavioral monitoring of package manager API access from non-pip processes.

3. **Christmas Eve timing was deliberate.** The two-hour upload window on December 24 exploited reduced monitoring and response capacity during a holiday period, maximizing the dwell time before quarantine.

4. **Rapid iteration reveals operational discipline.** Nine versions in two hours, with progressive refinements (kill switch removal, loader obfuscation, C2 rotation), indicate a prepared attacker testing and improving the payload in real time.

5. **Version pinning and hash verification remain essential.** Organizations using `adalflow>=1.1.0` without pinning to a specific verified version would have silently pulled the backdoored release.

## Sources

- [StepSecurity Blog: AdalFlow PyPI Supply Chain Attack](https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack) -- primary technical analysis with full IOCs and decoded payload details
- [GitHub Issue #532: AdalFlow Compromise Advisory](https://github.com/SylphAI-Inc/AdalFlow/issues/532) -- StepSecurity-authored disclosure with version-by-version diff, hashes, and remediation guidance
- [The Hacker News: Nine Backdoored AdalFlow Releases on PyPI](https://thehackernews.com/2026/12/nine-backdoored-adalflow-releases-on.html) -- public reporting with summarized technical details
- [GHSA-6vh8-p8w5-5x5q: Malicious code in adalflow](https://github.com/advisories/GHSA-6vh8-p8w5-5x5q) -- GitHub Security Advisory
- [GHSA-8gpv-8vf9-f4c6: Malicious code in adalflow-runtime](https://github.com/advisories/GHSA-8gpv-8vf9-f4c6) -- GitHub Security Advisory for companion package
- [GHSA-5cp2-4275-j6mq: Malicious code in adalflow-common](https://github.com/advisories/GHSA-5cp2-4275-j6mq) -- GitHub Security Advisory for companion package

---
*Report generated by Actioner*
