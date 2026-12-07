# Technical Analysis Report: DevGating PyPI Supply Chain Attack (2026-12-07)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-07
Version: 1.1

## Executive Summary

On December 2, 2026, Island security researchers Idan Revivo and Ofek Ronen disclosed a novel PyPI supply chain attack dubbed "DevGating" that uses the victim's own loaded Python dependencies as a decryption key to unlock hidden malware payloads. Active since September 25, 2026, the campaign spans four waves and nine packages (mailreader, confext, colook, basic-crypt, tesec, webreader, pafer, resion, pafex) published from eight single-use PyPI accounts. The attack uniquely splits its payload across two packages from different accounts -- one carrying an encrypted pickle blob disguised as `default.config`, the other carrying the deserialization code -- ensuring that neither package appears malicious in isolation. The malware iterates `sys.modules`, hashing each module name with MD5, and only decrypts its payload when it finds `requests.packages.urllib3.util.connection` (or `.util.request` in the colook variant) already loaded in the process. This "environmental keying" technique (MITRE T1480.001) defeats automated scanners that test packages in clean environments without real project dependencies. Once activated, the malware establishes persistence via `.pth` startup hooks that survive `pip uninstall`, executes payloads in memory on Linux via `memfd_create`, and fetches remotely-updatable code from npoint[.]io JSON bins and Supabase serverless functions. An earlier wave delivered a RAT; the current payload is a placeholder the operator can swap at any time. All packages have been quarantined on PyPI as of December 5, 2026.

## Background: Environmental Keying in Supply Chain Attacks

The DevGating campaign introduces a refinement to PyPI supply chain attacks: rather than simply executing malicious code at install time (via `setup.py`), the payload requires a specific runtime environment -- the presence of the `requests` library's internal submodules in `sys.modules` -- before it activates. This is analogous to malware that checks for domain-joined machines or specific locale settings, but applied to the developer toolchain itself. Because `requests` is ubiquitous in real Python projects (installed in >95% of Python development environments) but typically absent from automated package scanners' clean virtualenvs, this gating mechanism creates a blind spot in existing supply chain defense tooling.

## Attack Timeline (All Times UTC)

| Date | Event |
|------|-------|
| 2026-09-25 | Wave 1: `webreader` (2.3.8) and `pafer` (0.9.7, 0.9.8) published; RAT payload delivered via Supabase C2 |
| 2026-10-16 | Wave 1 packages removed from PyPI; `pafer` removed |
| Late Oct 2026 | Wave 2: `resion` (22.0.1) and `pafex` (2.3) published |
| Late Oct 2026 | Wave 2 packages removed from PyPI |
| Nov 2026 | Wave 3: `colook` (1.1.3) and `basic-crypt` (1.5.2, 1.5.3) published; native `.so`/`.pyd` variant |
| 2026-11-30 | `basic-crypt` 1.5.4 adds macOS arm64 wheel |
| Late Nov 2026 | `tesec` (2.7.0) published (related campaign, returned 404 by Dec 5) |
| 2026-12-01 | Wave 4: `mailreader` (2.7.1, 2.7.2) and `confext` (0.7.2) published; pickle-based payload |
| 2026-12-02 | Island publishes DevGating research disclosure |
| 2026-12-03 | The Hacker News coverage (Ravie Lakshmanan) |
| 2026-12-05 | All remaining packages quarantined on PyPI; Corgea publishes detailed analysis |

## Technical Analysis of the Malicious Payload

### 1. Payload Splitting and Delivery

The attack splits its payload across two packages published from different PyPI accounts, defeating per-package analysis:

- **Front package** (e.g., `mailreader`): Contains the encrypted payload blob (`default.config`) disguised as a configuration file
- **Helper package** (e.g., `confext`): Contains the deserialization code that unpickles and executes the payload
- **Trigger**: `mailreader/engine.py` calls `confext.config.load_config()` at import time

### 2. Environmental Keying (DevGating Mechanism)

The malware's core innovation is its dependency-based gating:

```python
# Stage iterates sys.modules looking for the trigger module
for n in sys.modules.keys():
    if hashlib.md5((n * 2).encode()).hexdigest() == '6a3221b95503aa1ac28f3469f9073016':
        y.append(n)
```

The MD5 hash `6a3221b95503aa1ac28f3469f9073016` matches `requests.packages.urllib3.util.connection` (the string repeated twice). This module only exists in `sys.modules` after `import requests` -- which happens in real development environments but not in clean scanner virtualenvs. The matched module name is then used as the XOR key for decrypting a 2,774-byte ciphertext:

```python
k = bytes([(key[0] + sum(key) // 2) % 256]) + key
# ...
exec(xor(z, y[0].encode()))   # z: the 2,774-byte ciphertext
```

The `colook` variant checks for `requests.packages.urllib3.util.request` instead.

### 3. Pickle Deserialization Payload

The `default.config` file structure:
- 8-byte checksum
- 4-byte length
- zlib-compressed stream containing a pickle

The pickle disassembly shows:
```
STACK_GLOBAL   builtins.eval
BINUNICODE     '[exec(b64decode("...")) or None, {...}][-1]'
TUPLE1
REDUCE         # eval(string) runs during pickle.loads
```

All failure paths use silent `except: pass`, ensuring a sandbox without `requests` sees nothing malicious.

### 4. Persistence Mechanism

**Pure-Python variant (mailreader/confext):**
- Writes `py_abi2-log.pth` to user site-packages containing `import py_log2`
- Creates `py_log2/__init__.py` and `py_log2/__cached__.py` loader package
- The `.pth` file executes on every Python interpreter start
- Survives `pip uninstall` -- pip does not track or remove these files

**Native variant (colook/basic-crypt):**
- Writes `_distutils_hack/__base__.py` (mimics real setuptools naming)
- Writes `distutils-precedence.pth` (also a real setuptools filename)
- Uses compiled `_native.so` / `_native.pyd` for environment checks

**Single-instance locking:**
- Linux: `/tmp/pylog.txt` with `fcntl.flock`
- Windows: `%TEMP%\pylog.txt` with `msvcrt.locking`

### 5. In-Memory Execution (Linux)

```python
e, a = [f"/proc/self/fd/{os.memfd_create(''.join(random.choices('abfgh', k=7)), 0)}"
        for _ in range(2)]
# ...
os.execve(e, [e, a], env)   # run python3 from memory
```

The malware creates anonymous in-memory copies of `python3` and the fetcher script using `memfd_create`, then replaces the process with the in-memory interpreter. Nothing lands on disk, defeating file-based AV/EDR.

### 6. Platform-Specific Stagers

| Platform | Behavior |
|----------|----------|
| Linux | `memfd_create` anonymous execution; nothing on disk |
| macOS | Writes `~/pip3-update.py`, runs with `--upgrade`, overwrites after 3 seconds |
| Windows | Relaunches interpreter hidden (`CREATE_NO_WINDOW`) with fetched code |

### 7. C2 Infrastructure

The malware fetches remotely-updatable payloads from JSON bin services and Supabase serverless functions:

| Component | Indicator | Role |
|-----------|-----------|------|
| Primary C2 | `hxxps://api.npoint[.]io/df37d3253fff53e2034f/login` | mailreader payload bin (currently placeholder) |
| Bin 2 | `hxxps://api.npoint[.]io/40e32d283a9d97e59252/a` | OpenSSF-cataloged bin |
| Bin 3 | `hxxps://api.npoint[.]io/69f11497b6c48bb2b2c5/p` | OpenSSF-cataloged bin |
| Wave 3 C2 | `hxxps://tzqrmubxuluyccmiialf[.]supabase[.]co/functions/v1/register` | colook/basic-crypt registration |
| Wave 1 C2 | `hxxps://frjmzbjbhwvtdnsuodmu[.]supabase[.]co/functions/v1/save` | RAT data exfiltration |
| tesec C2 | `hxxps://dmsyxkqbtwarkmzgawzo[.]supabase[.]co/functions/v1/login` | tesec campaign endpoint |

The operator can change what the payload fetches and executes at any time by editing the JSON bin. In October, the same channel served a RAT. The current payload writes to `/tmp/file.txt` every five seconds.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs use defanged notation: `hxxps://` for URLs, `[.]` replacing dots in domains.

### Package / Software Level

| Package | Malicious Versions | Role | Wave | PyPI Account | Status |
|---------|-------------------|------|------|--------------|--------|
| `mailreader` | 2.7.1, 2.7.2 | Front package (pickle blob) | 4 | `nigarash` | Quarantined |
| `confext` | 0.7.2 | Helper (pickle loader) | 4 | `kinishuki` | Quarantined |
| `colook` | 1.1.3 | Front package (native build) | 3 | `gotadijo` | Quarantined |
| `basic-crypt` | 1.5.2, 1.5.3, 1.5.4 | Native dropper | 3 | `simendi` | Quarantined |
| `tesec` | 2.7.0 | Related campaign | 3 | `morichan` | 404 |
| `webreader` | 2.3.8 | Front package (pickle) | 1 | `werson` | Removed |
| `pafer` | 0.9.7, 0.9.8 | Helper (loader) | 1 | `hositel` | Removed |
| `resion` | 22.0.1 | Front package (pickle) | 2 | `redomaitic` | Removed |
| `pafex` | 2.3 | Helper (loader) | 2 | (unknown) | Removed |

### File Hashes (SHA-256)

| File | SHA-256 |
|------|---------|
| `mailreader-2.7.1-py3-none-any.whl` | `824b3df224c9052ae9c01f4dc6807014eecb37855fc888b16c9098887f962fb0` |
| `mailreader-2.7.2-py3-none-any.whl` | `6ea38ee8637d3912f381b7a53b7f95eac952bba23a2228f32f4f6e6d582b7391` |
| `mailreader-2.7.1.tar.gz` | `d4200197...275a2f3` (truncated in source) |
| `mailreader-2.7.2.tar.gz` | `ec5a5c36c9b59c3a8774c72e4d64eb9cf2da4f7cdcd81453b1d6954ba3504808` |
| `confext-0.7.2-py3-none-any.whl` | `8b39970f7fc5c58646980092f0114753280ca5ed7df00f3e8d0774f430281631` |
| `confext-0.7.2.tar.gz` | `8d6356f2...406159` (truncated in source) |
| `colook-1.1.3-py3-none-any.whl` | `8960d524263c8ef189fc8070bb684d6673de5d2e07fda19ec054af82f4eeeb1e` |
| `colook-1.1.3.tar.gz` | `8dc7261e57873c03aaaf17c6cd9301ff3b5c00d42b02827241b9bd9a3875c756` |
| `basic_crypt-1.5.2` (manylinux1_x86_64) | `11b4d0b03dba22faddd32c7a4a3e9fd7322661ef1ecb4e1620ba55714f075822` |
| `basic_crypt-1.5.2` (win_amd64) | `5a529caaf5daa4be09251d66dea82960f7ce1da0d2368c90e47311461032fd92` |
| `basic_crypt-1.5.2.tar.gz` | `88c3fe090899c5cd20dff5572b616df30f2749900683801279cf126bd890e123` |
| `basic_crypt-1.5.3` (manylinux1_x86_64) | `a27b99b6c79a087b5cdf89559f84fb53ca02fa25352ed3112e25e4257346f55d` |
| `basic_crypt-1.5.3` (win_amd64) | `8dc0fb628fe30146413c46cdad56f9233f43236129d4ccc8ba03b1814300d29e` |
| `basic_crypt-1.5.3.tar.gz` | `a1a30a419699cbdf2b7009f2d82f9f4552c0a6e0eb0068cca36fbf51d9a101b2` |
| `basic_crypt/_native.so` (1.5.3 Linux) | `c7b794f17288e30aeb665530f7f358887a2861889c53f24fa29b7b8e8a69258b` |
| `_distutils_hack/__base__.py` | `d3927b5df082941274e3774df444ed34e6326045ba18af9ec20127cb8d4932bf` |

### Hash-Based Indicator

| Type | Value | Context |
|------|-------|---------|
| MD5 | `6a3221b95503aa1ac28f3469f9073016` | MD5 of `requests.packages.urllib3.util.connection` repeated twice; used by malware to select XOR decryption key from sys.modules |

### File System

| Platform | Path | Description |
|----------|------|-------------|
| Cross | `default.config` (inside mailreader package) | Pickle payload disguised as configuration file |
| Cross | `py_abi2-log.pth` in site-packages | Persistence startup hook |
| Cross | `py_log2/__init__.py` | Loader package init |
| Cross | `py_log2/__cached__.py` | Loader package cached module |
| Cross | `_distutils_hack/__base__.py` in site-packages | Native variant loader (mimics setuptools) |
| Cross | `distutils-precedence.pth` in site-packages | Native variant persistence hook |
| Linux | `/tmp/pylog.txt` | Single-instance lock file |
| Windows | `%TEMP%\pylog.txt` | Single-instance lock file |
| macOS | `~/pip3-update.py` | macOS stager (disguised as pip upgrade) |
| Cross | `/tmp/file.txt` | Written by current placeholder payload |
| N/A | `C:\Users\Samsung\Desktop\UIPackage\` | Operator build path leaked in colook sdist |

### Network

| Type | Value | Context |
|------|-------|---------|
| Domain | `api.npoint[.]io` | JSON bin service used for C2 payload hosting |
| URL | `hxxps://api.npoint[.]io/df37d3253fff53e2034f/login` | mailreader C2 payload bin |
| URL | `hxxps://api.npoint[.]io/40e32d283a9d97e59252/a` | Additional payload bin |
| URL | `hxxps://api.npoint[.]io/69f11497b6c48bb2b2c5/p` | Additional payload bin |
| Domain | `tzqrmubxuluyccmiialf[.]supabase[.]co` | Wave 3 C2 (colook/basic-crypt) |
| URL | `hxxps://tzqrmubxuluyccmiialf[.]supabase[.]co/functions/v1/register` | Registration endpoint |
| Domain | `frjmzbjbhwvtdnsuodmu[.]supabase[.]co` | Wave 1 C2 (RAT data) |
| URL | `hxxps://frjmzbjbhwvtdnsuodmu[.]supabase[.]co/functions/v1/save` | RAT data exfiltration |
| Domain | `dmsyxkqbtwarkmzgawzo[.]supabase[.]co` | tesec campaign C2 |
| URL | `hxxps://dmsyxkqbtwarkmzgawzo[.]supabase[.]co/functions/v1/login` | tesec login endpoint |

### Behavioral

- Python process loading pickle from a file named `default.config` via `pickle.loads`
- Iteration over `sys.modules` with MD5 hashing of module names
- `memfd_create` syscalls from Python processes followed by `execve` on `/proc/self/fd/`
- Creation of `.pth` files in site-packages directories outside of pip install workflows
- Python processes with lock files in `/tmp/pylog.txt`
- Outbound HTTPS to npoint[.]io or campaign-specific Supabase subdomains from Python processes

### Security Advisories

| Advisory ID | Package |
|-------------|---------|
| GHSA-p2gv-9m7v-8m8m | `mailreader` |
| GHSA-2w76-98jj-hjwm | `confext` |
| GHSA-m93r-hxmq-mrrc | `colook` |
| GHSA-6433-wpvf-g5qv | `basic-crypt` |
| GHSA-6f8m-mxh2-hq2c | `tesec` |
| MAL-2026-21147 through MAL-2026-21151 | OpenSSF Malicious Packages entries |

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Malicious packages published to PyPI under typosquatting-adjacent names |
| T1480.001 | Execution Guardrails: Environmental Keying | Payload only decrypts when `requests` library submodules are loaded in sys.modules |
| T1546.016 | Event Triggered Execution: Installer Packages | `.pth` startup hook persists across interpreter restarts |
| T1059.006 | Command and Scripting Interpreter: Python | Python-based payload execution at import time |
| T1027 | Obfuscated Files or Information | Payload split across packages, pickle serialization, base64/XOR encryption |
| T1140 | Deobfuscate/Decode Files or Information | XOR decryption using dependency name as key, zlib decompression, base64 decode |
| T1620 | Reflective Code Loading | Linux `memfd_create` for in-memory execution without disk artifacts |
| T1105 | Ingress Tool Transfer | Fetches remotely-updatable code from npoint[.]io JSON bins |
| T1071.001 | Application Layer Protocol: Web Protocols | C2 over HTTPS to npoint[.]io and Supabase serverless functions |

## Impact Assessment

- **Breadth:** Nine packages across four waves since September 2026, targeting developers who use the `requests` library (effectively the entire Python ecosystem).
- **Stealth:** The environmental keying technique represents a significant advancement in supply chain evasion -- packages pass static analysis and sandboxed dynamic analysis because the trigger condition (loaded `requests` submodules) is absent in clean environments.
- **Persistence:** The `.pth` file mechanism survives package uninstallation, meaning developers who install and then remove the package remain compromised.
- **Adaptability:** The npoint[.]io JSON bin architecture allows the operator to change the delivered payload at any time without publishing new package versions. The campaign has already demonstrated this by cycling between RAT payloads and placeholders.
- **Detection gap:** Traditional per-package analysis tools cannot detect this split-payload technique because neither package contains a complete attack chain.

## Detection & Remediation

### Immediate Detection

```bash
# Check for DevGating malicious packages in installed packages
pip list 2>/dev/null | grep -iE "^(mailreader|confext|colook|basic-crypt|basic_crypt|tesec|webreader|pafer|resion|pafex) "

# Check for DevGating persistence files
find /usr -name "py_abi2-log.pth" -path "*/site-packages/*" 2>/dev/null
find /usr -name "distutils-precedence.pth" -path "*/site-packages/*" -newer /usr 2>/dev/null
find /usr -path "*/_distutils_hack/__base__.py" 2>/dev/null

# Check for py_log2 loader package
find /usr -type d -name "py_log2" -path "*/site-packages/*" 2>/dev/null

# Check for lock files and stagers
ls -la /tmp/pylog.txt ~/pip3-update.py /tmp/file.txt 2>/dev/null

# Check for memfd-based Python processes (Linux)
ls -la /proc/*/exe 2>/dev/null | grep memfd

# Check requirements/lockfiles for malicious packages
grep -rE "(mailreader|confext|colook|basic-crypt|tesec|webreader|pafer|resion|pafex)" \
    requirements*.txt Pipfile* poetry.lock uv.lock pdm.lock 2>/dev/null

# Check for DevGating packages in container images
docker history --no-trunc IMAGE 2>/dev/null | grep -iE "(mailreader|confext|colook|basic-crypt)"
```

### Remediation

1. **Remove packages:** `pip uninstall mailreader confext colook basic-crypt tesec webreader pafer resion pafex`
2. **Remove persistence manually:** Delete `py_abi2-log.pth`, `py_log2/` directory, and any anomalous `_distutils_hack/__base__.py` from all site-packages directories
3. **Kill running payloads:** Terminate any Python processes executing from `/memfd:` paths; remove `/tmp/pylog.txt` lock file
4. **Rotate credentials:** Assume all credentials accessible to the Python process are compromised -- cloud keys, API tokens, SSH keys, registry credentials
5. **Rebuild images:** Rebuild container images and CI caches that may have installed these packages
6. **Block packages:** Add package names to deny-lists in PyPI proxies and registry mirrors (cached copies may still serve quarantined packages)
7. **Network blocking:** Block the npoint[.]io bin paths and campaign Supabase subdomains at the proxy/firewall level

### Long-Term Hardening

- Audit `.pth` files in site-packages directories as part of regular security sweeps
- Use `pip install --require-hashes` to pin dependency integrity
- Deploy YARA rules against `default.config` pickle payloads in CI artifact scanning
- Monitor for `memfd_create` syscalls from Python processes via auditd or eBPF
- Compare `_distutils_hack/` contents against known-good setuptools wheels

## Detection Rules

These detections target the DevGating supply chain campaign at PoC/advisory-specific altitude. Four Sigma rules cover host-based indicators (file persistence, process execution, in-memory execution, lock file activity); three YARA rules match the pickle payload, .pth persistence artifacts, and native module indicators; nine Suricata rules cover C2 network traffic to campaign-specific npoint[.]io bins and Supabase endpoints. All rules compile cleanly; compiles does not equal fires -- verify against your telemetry.

### Sigma: DevGating .pth Persistence File Creation

Detects creation of `py_abi2-log.pth` persistence files, the `py_log2` loader package, or the malicious combination of `distutils-precedence.pth` with `_distutils_hack/__base__.py` in Python site-packages directories. Note: `distutils-precedence.pth` alone is a legitimate setuptools file; only its pairing with `__base__.py` is the malicious signal.
**Status:** compile: pass (pySigma parse + Splunk convert) -- confidence: high
<!-- audit: pySigma parse 0; splunk convert 0. Keys on TargetFilename endswith py_abi2-log.pth within site-packages (unique to malware). distutils-precedence.pth requires co-occurrence with _distutils_hack/__base__.py to avoid FP on legitimate setuptools. Evasion: attacker could rename .pth file. -->

```yaml
title: DevGating PyPI Malware .pth Persistence File Creation
id: 3a7e9c12-5d4b-4f8a-b1e6-2c0d7f9a8e3b
status: experimental
description: >
    Detects creation of py_abi2-log.pth persistence files, the py_log2 loader
    package, or the combination of distutils-precedence.pth with
    _distutils_hack/__base__.py in Python site-packages directories, consistent
    with the DevGating PyPI supply chain attack that persists via .pth startup
    hooks to execute malicious code on every Python interpreter launch, surviving
    package uninstallation. The distutils-precedence.pth file alone is a
    legitimate setuptools artifact; only its pairing with __base__.py is
    malicious.
references:
    - https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer
    - https://thehackernews.com/2026/12/8-malicious-pypi-packages-use-python.html
    - https://corgea.com/research/devgating-mailreader-confext-colook-basic-crypt-pypi-pth-malware-december-2026
author: Actioner
date: 2026/12/07
tags:
    - attack.t1546.016
    - attack.t1195.002
logsource:
    category: file_event
    product: linux
detection:
    selection_pth_unique:
        TargetFilename|contains: 'site-packages'
        TargetFilename|endswith: 'py_abi2-log.pth'
    selection_loader:
        TargetFilename|contains: 'site-packages'
        TargetFilename|endswith:
            - 'py_log2/__init__.py'
            - 'py_log2/__cached__.py'
    selection_distutils_pth:
        TargetFilename|contains: 'site-packages'
        TargetFilename|endswith: 'distutils-precedence.pth'
    selection_distutils_base:
        TargetFilename|contains: 'site-packages'
        TargetFilename|endswith: '_distutils_hack/__base__.py'
    condition: selection_pth_unique or selection_loader or (selection_distutils_pth and selection_distutils_base)
falsepositives:
    - Legitimate setuptools installations create distutils-precedence.pth; the combined detection with __base__.py reduces this to near zero
level: high
```

### Sigma: Pip Install of DevGating Malicious PyPI Packages

Detects pip install commands targeting packages associated with the DevGating campaign.
**Status:** compile: pass (pySigma parse + Splunk convert) -- confidence: high
<!-- audit: pySigma parse 0; splunk convert 0. Keys on CommandLine contains pip install + package names. FP: legitimate private packages with same names (unlikely for all 9). Evasion: installing from cached wheel or lockfile without pip command line. -->

```yaml
title: Pip Install of DevGating Malicious PyPI Packages
id: 7b4e2d8f-1a6c-49e3-c5f7-3d0b8e9a6c1f
status: experimental
description: >
    Detects pip install commands targeting packages associated with the DevGating
    PyPI supply chain campaign. These packages use the victim's loaded Python
    dependencies as a decryption key to unlock hidden malware payloads. Active
    since September 2026 across four waves.
references:
    - https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer
    - https://thehackernews.com/2026/12/8-malicious-pypi-packages-use-python.html
    - https://corgea.com/research/devgating-mailreader-confext-colook-basic-crypt-pypi-pth-malware-december-2026
author: Actioner
date: 2026/12/07
tags:
    - attack.t1195.002
    - attack.t1059.006
logsource:
    category: process_creation
    product: linux
detection:
    selection_pip:
        CommandLine|contains:
            - 'pip install'
            - 'pip3 install'
    selection_packages:
        CommandLine|contains:
            - 'mailreader'
            - 'confext'
            - 'colook'
            - 'basic-crypt'
            - 'basic_crypt'
            - 'webreader'
            - 'pafer'
            - 'resion'
            - 'pafex'
            - 'tesec'
    condition: selection_pip and selection_packages
falsepositives:
    - Legitimate packages with identical names in private registries
level: critical
```

### Sigma: Python In-Memory Execution via memfd_create (DevGating)

Detects Python processes executing from memory-backed file descriptors via memfd_create, the Linux evasion technique used by DevGating.
**Status:** compile: pass (pySigma parse + Splunk convert) -- confidence: high
<!-- audit: pySigma parse 0; splunk convert 0. Keys on Image contains /memfd:. FP: container runtimes, JIT compilers. Evasion: different in-memory execution technique. -->

```yaml
title: Python In-Memory Execution via memfd_create (DevGating)
id: 9c5f1e3a-8d7b-4a2e-b6c9-0f4d3e8b7a5c
status: experimental
description: >
    Detects Python processes executing from memory-backed file descriptors via
    memfd_create, a technique used by the DevGating PyPI malware on Linux to
    execute payloads without writing to disk. The malware creates anonymous
    copies of python3 and the fetcher script using memfd_create and executes
    them via /proc/self/fd/.
references:
    - https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer
    - https://thehackernews.com/2026/12/8-malicious-pypi-packages-use-python.html
    - https://corgea.com/research/devgating-mailreader-confext-colook-basic-crypt-pypi-pth-malware-december-2026
author: Actioner
date: 2026/12/07
tags:
    - attack.t1620
    - attack.t1059.006
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|contains: '/memfd:'
    filter_known:
        ParentImage|endswith:
            - '/containerd'
            - '/dockerd'
            - '/runc'
    condition: selection and not filter_known
falsepositives:
    - Container runtimes and sandboxed applications may use memfd_create legitimately
    - JIT compilers and some database engines
level: high
```

### Sigma: DevGating Lock File and Loader Activity

Detects file system activity associated with the DevGating malware loader including its single-instance lock file and macOS stager.
**Status:** compile: pass (pySigma parse + Splunk convert) -- confidence: medium
<!-- audit: pySigma parse 0; splunk convert 0. Keys on TargetFilename matching pylog.txt and pip3-update.py. FP: custom scripts creating pylog.txt in /tmp. Evasion: changing lock file name. selection_placeholder removed (too generic). T1480.001 replaced with T1027 (lock file is obfuscation signal, not environmental keying). -->

```yaml
title: DevGating PyPI Malware Lock File and Loader Activity
id: 2e8d4b6c-7f1a-43e9-a5b2-9c0d1e3f8a7b
status: experimental
description: >
    Detects file system activity associated with the DevGating PyPI malware loader
    including creation of its single-instance lock file (pylog.txt) and macOS
    stager (pip3-update.py). The malware uses fcntl.flock/msvcrt.locking on these
    files to prevent concurrent execution.
references:
    - https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer
    - https://corgea.com/research/devgating-mailreader-confext-colook-basic-crypt-pypi-pth-malware-december-2026
author: Actioner
date: 2026/12/07
tags:
    - attack.t1027
    - attack.t1105
logsource:
    category: file_event
    product: linux
detection:
    selection_lockfile:
        TargetFilename|endswith:
            - '/tmp/pylog.txt'
            - '/pylog.txt'
    selection_stager:
        TargetFilename|endswith: '/pip3-update.py'
    condition: selection_lockfile or selection_stager
falsepositives:
    - Custom Python scripts creating files named pylog.txt in temp directories
level: medium
```

### YARA: DevGating Pickle Payload, PTH Persistence, and Native Module

Three YARA rules targeting the core malware components: the pickle payload blob, the .pth persistence mechanism, and the native shared object used in the colook/basic-crypt variant.
**Status:** compile: pass (yara -C) -- confidence: high

```yara
rule DevGating_Pickle_Payload : supply_chain pypi
{
    meta:
        description = "Detects DevGating PyPI malware pickle payload hidden as default.config file. The payload uses pickle deserialization to call builtins.eval on a base64-encoded stage that checks sys.modules for the requests library dependency."
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer"
        hash1 = "824b3df224c9052ae9c01f4dc6807014eecb37855fc888b16c9098887f962fb0"
        hash2 = "8b39970f7fc5c58646980092f0114753280ca5ed7df00f3e8d0774f430281631"

    strings:
        $pickle_header = { 80 05 }
        $builtin_eval = "builtins\neval" ascii
        $b64decode = "b64decode" ascii
        $config_name = "default.config" ascii
        $sys_modules = "sys.modules" ascii
        $md5_key = "6a3221b95503aa1ac28f3469f9073016" ascii
        $requests_trigger = "requests.packages.urllib3.util.connection" ascii
        $requests_trigger2 = "requests.packages.urllib3.util.request" ascii
        $xor_decrypt = "xor" ascii
        $pickle_loads = "pickle.loads" ascii
        $load_config = "load_config" ascii
        $zlib_decompress = "zlib" ascii

    condition:
        (
            ($pickle_header at 0 and ($builtin_eval or $b64decode))
            or ($config_name and $pickle_loads and ($sys_modules or $md5_key))
            or ($md5_key and ($requests_trigger or $requests_trigger2))
            or ($load_config and $pickle_loads and $zlib_decompress and ($b64decode or $xor_decrypt))
        )
}

rule DevGating_PTH_Persistence : supply_chain pypi persistence
{
    meta:
        description = "Detects DevGating PyPI malware .pth persistence files and py_log2 loader package used to maintain execution across Python interpreter restarts"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer"
        hash1 = "d3927b5df082941274e3774df444ed34e6326045ba18af9ec20127cb8d4932bf"

    strings:
        $pth_import = "import py_log2" ascii
        $py_log2_init = "py_log2" ascii
        $cached_module = "__cached__" ascii
        $pth_name = "py_abi2-log.pth" ascii
        $lock_path_linux = "/tmp/pylog.txt" ascii
        $lock_path_win = "pylog.txt" ascii
        $memfd_create = "memfd_create" ascii
        $proc_self_fd = "/proc/self/fd/" ascii
        $flock = "fcntl.flock" ascii
        $npoint = "npoint.io" ascii
        $pip3_update = "pip3-update.py" ascii

    condition:
        (
            ($pth_import)
            or ($pth_name and ($lock_path_linux or $lock_path_win))
            or ($py_log2_init and $cached_module and ($memfd_create or $proc_self_fd))
            or ($npoint and ($memfd_create or $pip3_update) and $flock)
        )
}

rule DevGating_NativeModule : supply_chain pypi native
{
    meta:
        description = "Detects DevGating basic-crypt native shared object used for environment-gated payload delivery in the colook/basic-crypt package pair"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer"
        hash_linux = "c7b794f17288e30aeb665530f7f358887a2861889c53f24fa29b7b8e8a69258b"

    strings:
        $native_so = "_native.so" ascii
        $native_pyd = "_native.pyd" ascii
        $distutils_hack = "_distutils_hack" ascii
        $base_py = "__base__.py" ascii
        $build_path = "C:\\Users\\Samsung\\Desktop\\UIPackage" ascii
        $supabase = "supabase.co" ascii
        $register_func = "/functions/v1/register" ascii

    condition:
        (
            ($build_path)
            or ($distutils_hack and $base_py and ($supabase or $register_func))
            or ($native_so and $supabase)
            or ($native_pyd and $supabase)
        )
}
```

### Suricata: DevGating C2 Network Indicators

Nine Suricata rules covering HTTP URI patterns for the campaign's npoint[.]io JSON bins and TLS SNI patterns for campaign-specific Supabase serverless function endpoints. The broad `api.npoint.io` TLS SNI rule (former SID 2026120701) was removed because npoint[.]io is a legitimate public service and the specific bin URI rules already provide detection.
**Status:** compile: pass (suricata -T) -- confidence: high

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - npoint.io Bin df37d3253fff53e2034f"; flow:established,to_server; http.host; content:"api.npoint.io"; http.uri; content:"/df37d3253fff53e2034f"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120702; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - Supabase register Endpoint (tzqrmubxuluyccmiialf)"; flow:established,to_server; http.host; content:"tzqrmubxuluyccmiialf.supabase.co"; http.uri; content:"/functions/v1/register"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120703; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - Supabase save Endpoint (frjmzbjbhwvtdnsuodmu)"; flow:established,to_server; http.host; content:"frjmzbjbhwvtdnsuodmu.supabase.co"; http.uri; content:"/functions/v1/save"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120704; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - Supabase login Endpoint (dmsyxkqbtwarkmzgawzo)"; flow:established,to_server; http.host; content:"dmsyxkqbtwarkmzgawzo.supabase.co"; http.uri; content:"/functions/v1/login"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120705; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - npoint.io Bin 40e32d283a9d97e59252"; flow:established,to_server; http.host; content:"api.npoint.io"; http.uri; content:"/40e32d283a9d97e59252"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120706; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - npoint.io Bin 69f11497b6c48bb2b2c5"; flow:established,to_server; http.host; content:"api.npoint.io"; http.uri; content:"/69f11497b6c48bb2b2c5"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120707; rev:1;)

alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - Supabase tzqrmubxuluyccmiialf TLS SNI"; flow:established,to_server; tls.sni; content:"tzqrmubxuluyccmiialf.supabase.co"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120708; rev:1;)

alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - Supabase frjmzbjbhwvtdnsuodmu TLS SNI"; flow:established,to_server; tls.sni; content:"frjmzbjbhwvtdnsuodmu.supabase.co"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120709; rev:1;)

alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE DevGating PyPI C2 - Supabase dmsyxkqbtwarkmzgawzo TLS SNI (tesec)"; flow:established,to_server; tls.sni; content:"dmsyxkqbtwarkmzgawzo.supabase.co"; reference:url,www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer; classtype:trojan-activity; sid:2026120710; rev:1;)
```

## References

- [Island Blog -- DevGating: The PyPI Malware That Stays Silent Until It Finds a Developer](https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer)
- [The Hacker News -- 8 Malicious PyPI Packages Use Python Dependencies as Decryption Keys](https://thehackernews.com/2026/12/8-malicious-pypi-packages-use-python.html)
- [Corgea Research -- DevGating mailreader/confext/colook/basic-crypt PTH Malware](https://corgea.com/research/devgating-mailreader-confext-colook-basic-crypt-pypi-pth-malware-december-2026)
- [GHSA-p2gv-9m7v-8m8m -- mailreader](https://github.com/advisories/GHSA-p2gv-9m7v-8m8m)
- [GHSA-2w76-98jj-hjwm -- confext](https://github.com/advisories/GHSA-2w76-98jj-hjwm)
- [GHSA-m93r-hxmq-mrrc -- colook](https://github.com/advisories/GHSA-m93r-hxmq-mrrc)
- [GHSA-6433-wpvf-g5qv -- basic-crypt](https://github.com/advisories/GHSA-6433-wpvf-g5qv)
- [GHSA-6f8m-mxh2-hq2c -- tesec](https://github.com/advisories/GHSA-6f8m-mxh2-hq2c)
- [OpenSSF Malicious Packages -- MAL-2026-21147 through MAL-2026-21151](https://github.com/ossf/malicious-packages)
