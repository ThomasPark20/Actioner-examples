# Dirty Wrap (CVE-2026-145930): Linux kTLS Local Privilege Escalation

**Date:** 2026-12-17
**CVE:** CVE-2026-145930
**CVSS 3.1:** 7.8 (AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
**CWE:** CWE-787 (Out-of-bounds Write)
**Severity:** High / Important (Red Hat)
**Exploitation in the Wild:** None reported as of 2026-12-17
**PoC Available:** Yes -- public since 2026-12-16

---

## Executive Summary

Dirty Wrap is a local privilege escalation vulnerability in the Linux kernel's kTLS (kernel TLS) subsystem that allows an unprivileged local user to overwrite the in-memory page cache of any file they can read. The public proof-of-concept exploit uses this primitive to corrupt the cached copy of `/bin/su`, causing the next invocation to execute attacker-controlled code as root. The vulnerability has existed since kernel 4.20 (December 2018) and affects all major Linux distributions in their default configurations. The researcher also demonstrated container escape from default Docker containers to host root on Ubuntu 22.04 and 24.04.

## Vulnerability Details

### Root Cause

The flaw resides in the kTLS software send path in `net/tls/tls_sw.c`. When a user splices file pages into a TLS record using `splice()` and subsequently calls `send()`, the kernel's copy cursor is left stale. The next copy operation wraps around and writes into the spliced page -- which belongs to the page cache of a read-only file. The write is never marked dirty, so it never reaches disk.

**Key kernel functions involved:**
- `tls_clone_plaintext_msg()` (where the fix lands)
- `sk_msg_clone()`
- `sk_msg_iter_var_prev()`
- `splice_to_socket()` (makes exploitation deterministic on kernels 6.5+)

**Introducing commit:** `d829e9c4112b` ("tls: convert to generic sk_msg interface") -- Linux 4.20, December 2018
**Incomplete prior fix:** CVE-2024-0646 (commit `c5a595000e26`, January 2024)
**Complete fix:** commit `80a141905909`

### Exploitation Chain

1. **Module loading:** The exploit creates a user namespace and network namespace using `unshare()`, then creates a bond interface. The `bonding` driver depends on `tls` when `CONFIG_TLS_DEVICE` is set, so `tls` loads automatically -- no `CAP_NET_ADMIN` required.
2. **TLS socket setup:** The exploit creates a TCP socket and configures it for kernel TLS using `setsockopt()` with `TCP_ULP` set to "tls".
3. **Page cache attachment:** The exploit opens `/bin/su` for reading and uses `splice()` to attach its page cache pages into the TLS record.
4. **Stale cursor overwrite:** A subsequent `send()` on the TLS socket triggers the copy path with a stale cursor, overwriting the cached pages of `/bin/su` with attacker-controlled data.
5. **Root shell:** The next invocation of `/bin/su` executes the attacker's payload as root.

**Key characteristics:**
- Deterministic on kernels 6.5+ (no race condition)
- Older kernels require a ~1 second race, with failed races being harmless
- Change exists only in memory; on-disk binary untouched
- A reboot or `echo 3 > /proc/sys/vm/drop_caches` restores the original

### Container Escape

The researcher demonstrated host root escape from a default Docker container (no added capabilities or privileges) on Ubuntu 22.04 and 24.04. The prerequisite is that the host kernel has already loaded the `tls` module. Docker's default seccomp profile allows the syscalls needed for exploitation. This impacts shared CI runners, build systems, and multi-tenant Kubernetes nodes.

## Affected Versions

| Scope | Version Range |
|---|---|
| **Introduced** | Linux kernel 4.20 (December 2018) |
| **Fixed (mainline)** | 7.4-rc6 (December 6, 2026) |
| **Fixed (stable)** | 6.1.195, 6.6.165, 6.12.122, 6.18.68, 7.3.9 (December 14, 2026) |
| **No upstream fix** | 5.4.x, 5.10.x, 5.15.x branches |

### Distribution Status (as of 2026-12-17)

| Distribution | Status |
|---|---|
| **Debian unstable/trixie** | Fixed |
| **Debian bookworm** | Marked vulnerable at publication |
| **Red Hat (RHEL 8.10, 9.9, 10.3)** | Tested vulnerable; no fixed packages listed |
| **Ubuntu** | No CVE page published; 22.04/24.04 confirmed vulnerable |
| **SUSE/SLES** | Pending |
| **Fedora 45** | Confirmed vulnerable in default config |
| **Amazon Linux 2023** | Confirmed vulnerable |
| **RHEL 7.9, SLES 12 SP5** | Not affected |

### Confirmed Exploitable Distributions

The researcher confirmed root access on 6 major distribution families in default configurations:
- Ubuntu 22.04 LTS, Ubuntu 24.04 LTS
- Debian 13 (trixie)
- Red Hat Enterprise Linux 8.10, 9.9, 10.3
- Fedora 45
- SLES 16.1
- Amazon Linux 2023

## Technical Indicators

### Syscalls Used in Exploitation
- `unshare()` -- create user/network namespaces for module loading
- `clone()` with `CLONE_NEWUSER` / `CLONE_NEWNET` flags
- `setsockopt()` with `TCP_ULP` = "tls" (SOL_TCP level 6, option 31)
- `splice()` -- attach page cache pages to TLS record
- `send()` / `sendmsg()` -- trigger the stale cursor overwrite

### Files and Paths
- **Target binary:** `/bin/su` (or `/usr/bin/su`)
- **Alternative targets:** Any setuid-root binary (`/usr/bin/passwd`, `/usr/bin/sudo`, `/usr/bin/newgrp`, `/usr/bin/chsh`)
- **Kernel modules:** `tls`, `bonding`
- **Mitigation config:** `/etc/modprobe.d/dirtywrap.conf`
- **Vulnerable source:** `net/tls/tls_sw.c`

### IOCs
- **CVE:** CVE-2026-145930
- **Related CVE:** CVE-2024-0646
- **Fix commit:** `80a141905909ae1f46938180e7fb8c7291363c9a`
- **PoC repository:** github.com/agusnicco/DirtyWrap
- **Technical writeup:** agus.red/DirtyWrap
- **oss-security disclosure:** seclists.org/oss-sec/2026/q4/1214

### Behavioral Indicators
1. `tls` module loaded on systems not using kTLS (check `lsmod`)
2. Unprivileged processes issuing `splice()` against setuid binaries alongside TLS socket operations
3. Root shells or root-owned processes whose parent is a non-admin user, container entrypoint, or CI job, with no corresponding PAM/sudo authentication log
4. User namespace creation + network namespace + bond interface creation from non-container-runtime processes
5. Mismatch between running process memory mappings for setuid binaries and package manager checksums for the on-disk file

**Note:** Disk-based file integrity monitoring (AIDE, OSSEC, Tripwire) will NOT detect the in-memory modification. The on-disk binary remains untouched.

## MITRE ATT&CK Mapping

| Technique ID | Technique Name | Tactic | Relevance |
|---|---|---|---|
| T1068 | Exploitation for Privilege Escalation | Privilege Escalation | Core exploit technique -- kTLS bug exploited for root |
| T1611 | Escape to Host | Privilege Escalation | Container escape to host root via page cache corruption |
| T1548.001 | Setuid and Setgid | Privilege Escalation | Targets setuid-root binaries (/bin/su) |
| T1059.004 | Unix Shell | Execution | Spawns root shell via corrupted su binary |
| T1565.001 | Stored Data Manipulation | Impact | In-memory modification of cached executable |
| T1562.001 | Disable or Modify Tools | Defense Evasion | Corrupted binary evades file-integrity checks |

## Mitigation

### Immediate: Patch

Install the fixed kernel from your distribution and reboot. Verify the running kernel version matches a fixed release.

### Interim: Block kTLS Module

```bash
# Block the module from loading
echo "install tls /bin/false" | sudo tee /etc/modprobe.d/dirtywrap.conf

# Unload the module (also unload bonding, which depends on tls)
sudo modprobe -r bonding tls

# Clear any potentially tampered page cache
echo 3 | sudo tee /proc/sys/vm/drop_caches

# Verify the module is blocked
modprobe tls  # Should fail
```

**Caveats:**
- `blacklist tls` alone is insufficient -- `bonding` pulls in `tls` as a dependency
- Blocking kTLS disables kernel TLS offload for programs that depend on it (nginx, HAProxy, some OpenSSL configurations)
- Restricting unprivileged user namespaces does NOT help on hosts that already have kTLS loaded
- Custom kernels with `CONFIG_TLS=y` (built-in) cannot block it this way
- Apply the block on the host, not inside containers; LXC shares the host kernel

## Detection Rules

### Sigma Rules (6 rules)

| # | File | Description | Compile | Confidence |
|---|---|---|---|---|
| 1 | `2026-12-17-dirty-wrap-linux-lpe-ktls-module-load.yml` | Detects kTLS or bonding kernel module loads | PASS | Medium |
| 2 | `2026-12-17-dirty-wrap-linux-lpe-userns-netns-creation.yml` | Detects user/network namespace creation via unshare/clone | PASS | Low |
| 3 | `2026-12-17-dirty-wrap-linux-lpe-splice-setuid-binary.yml` | Detects splice() syscall targeting setuid binaries | PASS | High |
| 4 | `2026-12-17-dirty-wrap-linux-lpe-setsockopt-tcp-ulp-tls.yml` | Detects setsockopt TCP_ULP TLS from non-server processes | PASS | Medium |
| 5 | `2026-12-17-dirty-wrap-linux-lpe-unexpected-root-shell.yml` | Detects su execution as root without expected parent (PAM bypass) | PASS | High |
| 6 | `2026-12-17-dirty-wrap-linux-lpe-modprobe-mitigation-tampering.yml` | Detects creation/removal of dirtywrap.conf mitigation file | PASS | Medium |

All rules validated with `sigma check` (0 errors, 0 condition errors), and convert successfully to both Splunk and LogScale.

### YARA Rules (2 rules)

| # | File | Description | Compile | Confidence |
|---|---|---|---|---|
| 1 | `2026-12-17-dirty-wrap-linux-lpe-exploit-artifacts.yar` (DirtyWrap_Exploit_Artifact) | Detects compiled ELF exploit binaries with DirtyWrap indicators | PASS | High |
| 2 | `2026-12-17-dirty-wrap-linux-lpe-exploit-artifacts.yar` (DirtyWrap_Exploit_Script) | Detects exploit scripts/source with DirtyWrap indicators | PASS | Medium |

Compiled successfully with `yarac`.

### Network Rules (Snort/Suricata)

Not applicable. This is a local privilege escalation with no network indicators. All exploitation occurs via local syscalls against the kernel.

## Deployment Recommendations

1. **High Priority:** Deploy the `splice-setuid-binary` and `unexpected-root-shell` Sigma rules -- these are the highest-confidence indicators of active exploitation.
2. **Medium Priority:** Deploy the `ktls-module-load` and `setsockopt-tcp-ulp-tls` rules, with tuning to whitelist legitimate kTLS users on your infrastructure.
3. **Threat Hunt:** Use the YARA rules to scan for PoC artifacts on endpoints, CI runners, and container images.
4. **Audit Configuration:** Enable auditd rules for `splice`, `setsockopt`, and `unshare` syscalls if not already in place.
5. **Monitoring Gap:** Standard file integrity monitoring (FIM) tools will not detect the in-memory page cache corruption. Consider runtime security tools (Falco, Sysdig, Tetragon) that monitor syscall patterns.

## Disclosure Timeline

| Date | Event |
|---|---|
| December 2018 | Vulnerable code introduced (kernel 4.20, commit `d829e9c4112b`) |
| January 2024 | CVE-2024-0646 fixed (incomplete patch, commit `c5a595000e26`) |
| October 30, 2026 | Public kernel patches first posted |
| December 6, 2026 | Fix merged into mainline 7.4-rc6 |
| December 14, 2026 | Fixed stable kernels released (6.1.195, 6.6.165, 6.12.122, 6.18.68, 7.3.9) |
| December 15, 2026 | Kernel project published CVE-2026-145930 |
| December 16, 2026 | Public PoC exploit released by Juan Agustin Niccolini |
| December 17, 2026 | No in-the-wild exploitation reported |

## Context

Dirty Wrap is the latest in a series of 2026 Linux kernel page-cache-write vulnerabilities, following:
- **Copy Fail** (CVE-2026-31431) -- similar page cache write primitive
- **Dirty Frag** (CVE-2026-43284 + CVE-2026-43500) -- chained xfrm-ESP and RxRPC page cache writes
- **DirtyDecrypt** (CVE-2026-31635) -- another LPE in the same family
- **DirtyClone** (CVE-2026-43503) -- file-backed memory corruption via cloned packets

Mitigations for prior flaws do NOT block Dirty Wrap, and the Dirty Wrap mitigation does NOT block the others. Each requires its own patch.

## References

- [The Hacker News - Dirty Wrap Coverage](https://thehackernews.com/2026/12/new-linux-dirty-wrap-exploit-lets.html)
- [Phoenix Security - Technical Analysis](https://phoenix.security/dirty-wrap-cve-2026-145930-linux-ktls-root/)
- [TuxCare - Dirty Wrap CVE Analysis](https://tuxcare.com/blog/dirty-wrap-cve/)
- [Sam D James - Mitigation Guide](https://www.samdjames.uk/blog/dirtywrap-cve-2026-145930/)
- [KernelScan - Am I Vulnerable](https://kernelscan.io/blog/dirty-wrap-cve-2026-145930-am-i-vulnerable)
- [ThreatLandscape - Technical Summary](https://threatlandscape.io/blog/dirty-wrap-cve-2026-145930-linux-ktls-privilege-escalation)
- [Aviatrix - Threat Research](https://aviatrix.ai/threat-research-center/linux-dirty-wrap-exploit-cve-2026-145930-ktls-privilege-escalation/)
- [SecurityOnline - PoC Published](https://securityonline.info/linux-dirty-wrap-cve-2026-145930-poc/)
- PoC Repository: github.com/agusnicco/DirtyWrap
- Technical Writeup: agus.red/DirtyWrap
- oss-security Disclosure: seclists.org/oss-sec/2026/q4/1214
- Debian Security Tracker: security-tracker.debian.org/tracker/CVE-2026-145930
- Red Hat CVE Page: access.redhat.com/security/cve/CVE-2026-145930

## Researcher

**Juan Agustin Niccolini** -- discovered the vulnerability, wrote the PoC exploit, and authored the kernel fix. Additional independent reports by **Kyle Zeng** and **Eddy Tsalolikhin**.

---

*Report generated: 2026-12-17 | Classification: TLP:CLEAR*
