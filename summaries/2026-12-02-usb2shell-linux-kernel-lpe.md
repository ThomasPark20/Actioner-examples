# Technical Analysis Report: USB2Shell Linux Kernel LPE (2026-12-02)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-02
Version: 1.1

## Executive Summary

USB2Shell (CVE-2026-98232) is a stack buffer overflow in the Linux kernel SCSI core function `scsi_cdl_enable()` (in `drivers/scsi/scsi.c`) that allows a malicious USB device to gain root command execution without user login. The vulnerability was introduced in Linux 6.5 and affects all subsequent releases until patched. When a USB device identifies itself as an ATA disk supporting the Command Duration Limits (CDL) feature, the kernel copies device-supplied length values into a 64-byte stack buffer without bounds checking during automatic enumeration at plug-in time. A crafted device can read up to 64 bytes of kernel stack and overwrite a single byte, which researchers at Drivesec chained into arbitrary kernel memory writes, KASLR defeat, and root-level command execution on a stock Debian 6.12.22 kernel. The exploit is probabilistic but does not crash on failure, allowing retries. No in-the-wild exploitation has been reported. Physical USB access is required, limiting the attack to scenarios involving unattended machines such as kiosks, payment terminals, EV chargers, and embedded devices.

## Background: Linux SCSI Core and USB Mass Storage

The Linux kernel automatically enumerates USB storage devices when they are plugged in, loading the `usb-storage` or `uas` (USB Attached SCSI) driver modules. During this automatic scan, the SCSI core probes device capabilities including the Command Duration Limits (CDL) feature via MODE SENSE commands. The function `scsi_cdl_enable()` processes the device's response using a 64-byte stack buffer. This enumeration happens before any user interaction, login, or filesystem mount -- making it an attractive attack surface for physical-access privilege escalation.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2024-09 (approx.) | Vulnerable code introduced in Linux kernel 6.5 via commit `1b22cfb14142` |
| 2026-09 (approx.) | Fix merged upstream (commit `3d676e458fe0`) |
| 2026-10 (approx.) | CVE-2026-98232 published |
| 2026-12-01 | Drivesec publishes technical write-up at usb2shell[.]com; The Hacker News reports |

## Root Cause: Stack Buffer Overflow in scsi_cdl_enable()

The vulnerability resides in `scsi_cdl_enable()` within `drivers/scsi/scsi.c`. When a USB device identifies as an ATA target supporting CDL, the kernel issues a MODE SENSE command and copies the response into a 64-byte stack buffer (`buf`). Two unchecked length computations allow exploitation:

1. **Unsigned subtraction wrap:** The MODE SELECT length is computed from device-supplied values. If the device reports a total length shorter than its mode header and block descriptors, the unsigned subtraction wraps, causing `buf_data` to point past the stack buffer.
2. **Out-of-bounds read-modify-write:** A read-modify-write to `buf_data[4]` alters a byte outside the buffer (clearing its low two bits). Subsequently, `scsi_mode_select()` can copy up to 64 bytes from outside the buffer back to the device, disclosing kernel stack contents.

The researchers turned the single-byte write primitive into an arbitrary kernel memory write, defeated KASLR, constructed fake kernel data structures, and achieved root command execution when the device was unplugged. The exploit was demonstrated on a Debian machine running kernel `6.12.22+bpo-amd64` with KASLR enabled, using a Cynthion programmable USB tool.

## Technical Analysis of the Malicious Payload

### 1. USB Device Spoofing (Initial Access)

A programmable USB device (e.g., Cynthion, Rubber Ducky, or similar) presents itself as a USB mass storage device that identifies as an ATA disk with CDL support. This triggers automatic kernel module loading (`usb-storage` or `uas`) and device enumeration.

### 2. Stack Buffer Overflow (Exploitation)

During the automatic SCSI scan, `scsi_cdl_enable()` processes the crafted MODE SENSE response. The device supplies manipulated length values that cause the kernel to:
- Read up to 64 bytes of kernel stack memory (information disclosure to the device)
- Overwrite one byte on the kernel stack (clearing its low two bits)

### 3. Privilege Escalation Chain

The researchers chained the single-byte write into:
- Arbitrary kernel memory write capability
- KASLR bypass using leaked stack data
- Construction of fake kernel data structures
- Root command execution triggered at device unplug

### 4. Platform-Specific Behavior

#### Linux (x86_64)
- **Affected:** Kernels 6.5 through unfixed versions
- **Fixed in:** 6.6.158, 6.12.112, 6.18.54, 7.2.8, 7.3-rc4
- **Modules required:** `usb-storage` or `uas`
- **Demonstrated on:** Debian 6.12.22+bpo-amd64, stock KASLR configuration

#### Android
- Phone kernels on version 6.6+ are affected, but exploitation yielded only a memory leak (not root). Google's generic Android kernel and Samsung Galaxy A16 use compiler hardening that blocks the memory corruption step.

#### Debian
- Bookworm (6.1 kernel): Not affected -- vulnerable code not present
- Trixie: Fixed in 6.12.113-1 (DSA-6568-1)
- Bookworm linux-6.12 backport: Fixed in 6.12.113-1~deb12u1 (DLA-4850-1)

#### Red Hat
- Shipped the fix in a kernel numbered 5.14 (backport)

### 5. Anti-Forensics / Evasion Techniques

- The exploit triggers during automatic device enumeration, **before any user login or screen unlock**
- Failed exploitation attempts do not cause a kernel crash or panic, leaving no oops/panic artifacts
- No files are dropped; the exploit operates entirely in kernel memory
- Exploit can be retried silently on failure

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)

### Package / Software Level

| Package / Component | Vulnerable Version Range | Description |
|---------------------|--------------------------|-------------|
| Linux kernel | 6.5 through 6.6.157 | SCSI core `scsi_cdl_enable()` stack buffer overflow |
| Linux kernel | 6.7 through 6.12.111 | Same vulnerability on the 6.12 stable branch |
| Linux kernel | 6.13 through 6.18.53 | Same vulnerability on the 6.18 stable branch |
| Linux kernel | 6.19 through 7.2.7 | Same vulnerability on the 7.2 stable branch |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Linux | `drivers/scsi/scsi.c` | N/A (source file) | Contains the vulnerable `scsi_cdl_enable()` function |

No dropped files, malware binaries, or persistent file artifacts are associated with this exploit.

### Network

No network indicators. This is a physical-access, local privilege escalation exploit.

### Behavioral

- **Kernel module loading:** The `usb_storage` or `uas` kernel modules must be loaded for exploitation. On systems where USB mass storage is not expected, module load events are anomalous.
- **USB device enumeration:** Kernel log messages related to USB mass storage device detection and SCSI device attachment precede exploitation.
- **No crash artifacts:** Failed exploit attempts do not produce kernel panics, oopses, or crash dumps.
- **Sysfs indicators:** Systems with `authorized_default=0` on USB host controllers are protected (pre-authorization prevents driver loading).

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1200 | Hardware Additions | Malicious USB device physically connected to target system |
| T1068 | Exploitation for Privilege Escalation | Stack buffer overflow in `scsi_cdl_enable()` chained to root |

## Impact Assessment

- **Breadth:** All Linux systems running kernel 6.5+ with USB mass storage support and physically accessible USB ports. This includes servers, workstations, kiosks, payment terminals, IoT/embedded devices, EV chargers, and car infotainment systems.
- **Depth:** Full root compromise from an unprivileged physical-access starting point. The exploit bypasses KASLR and runs before any user authentication.
- **Stealth:** High -- no crashes, no log artifacts beyond normal USB enumeration, no files dropped. Failed attempts are silent.
- **In-the-wild:** No known exploitation as of 2026-12-02. Not in CISA KEV catalog.

## Detection & Remediation

### Immediate Detection

**Check if your kernel is vulnerable:**
```bash
# Download and review the checker script from the researchers
curl -O https://usb2shell.com/tools/usb2shell-check.sh
# Review before running
less usb2shell-check.sh
bash usb2shell-check.sh
```

**Check if vulnerable modules are loaded:**
```bash
# Check if usb_storage or uas modules are currently loaded
lsmod | grep -E '^(usb_storage|uas)\b'

# Check if modules exist for the running kernel
find /lib/modules/$(uname -r) -name 'usb-storage.ko*' -o -name 'uas.ko*'
```

**Check USB authorization status:**
```bash
# Check if USB devices require authorization before driver loading
cat /sys/bus/usb/devices/usb*/authorized_default
# 0 = authorization required (protected), 1 = auto-authorized (vulnerable)
```

**Note:** The checker script uses upstream version numbers and may miss vendor backports. Always verify against your distribution's security advisories.

### Remediation

1. **Update the kernel** to a version containing the fix:
   - 6.6.158+ (6.6 LTS branch)
   - 6.12.112+ (6.12 branch)
   - 6.18.54+ (6.18 branch)
   - 7.2.8+ (7.2 branch)
   - 7.3-rc4+ (mainline)
   - Or your distribution's patched version (Debian DSA-6568-1 / DLA-4850-1; Red Hat backport)
2. **If immediate patching is not possible:**
   - Block `usb-storage` and `uas` modules: `echo "blacklist usb_storage" >> /etc/modprobe.d/blacklist-usb-storage.conf && echo "blacklist uas" >> /etc/modprobe.d/blacklist-usb-storage.conf`
   - **Caveat:** Blacklisting is ineffective if the module is compiled built-in (`CONFIG_USB_STORAGE=y`). Verify with: `grep CONFIG_USB_STORAGE /boot/config-$(uname -r)` -- if the value is `y` (not `m`), patching or USB authorization controls are the only mitigations.
   <!-- revision: added built-in module caveat per critic -->
   - Enable USB device authorization: set `authorized_default=0` on USB host controllers or deploy USBGuard

### Long-Term Hardening

- Deploy **USBGuard** to enforce device allow-listing on all systems with physical USB exposure
- Set `authorized_default=0` on USB host controllers in production/kiosk environments
- Blacklist `usb-storage` and `uas` kernel modules on systems that do not need USB mass storage
- Monitor kernel module loading via auditd with a rule for `KERN_MODULE` events
- Implement physical USB port blocking/disabling on unattended systems (kiosks, terminals, embedded devices)

## Detection Rules

<!-- revision: rewrote detection intro to state no artifact-level detection is possible; relabeled rules as TTP/behavioral -->
**No exploit-specific or artifact-level detection is possible for CVE-2026-98232.** The exploit operates entirely in kernel memory during automatic USB enumeration, produces no distinctive log entries, file artifacts, or network traffic, and is indistinguishable from normal USB storage activity at the event level. The two Sigma rules below are TTP/behavioral detections that fire on a universal precondition (USB storage module loading), not on the exploit itself. They are useful **only on systems where USB mass storage is explicitly prohibited** (hardened servers, kiosks, locked-down endpoints). On any system where users routinely plug in USB drives, these rules will produce a high volume of true-positive-but-benign alerts.

### Sigma: USB Mass Storage Kernel Module Load via Auditd

<!-- revision: relabeled TTP/behavioral, downgraded confidence to low, Sigma level to low per critic -->
TTP/behavioral detection: fires on USB storage module loads via auditd, a universal precondition for this exploit that also occurs on every legitimate USB storage connection. Useful only on systems where USB mass storage is explicitly prohibited.
**Status:** compile ✅ compiles · confidence: low
**Caveat:** This rule detects normal USB activity; deploy only where USB mass storage policy forbids it.
<!-- audit: sigma check exit 0 (excluding attacktag — MITRE API unreachable from this environment, tags are valid T1200/T1068). splunk convert exit 0: type="KERN_MODULE" name IN ("usb_storage", "uas"). log_scale convert exit 0. No auditd-specific pipeline available to schema-map. Values are real module names, not defanged. No encoding concerns (string field matching, not numeric). -->
```yaml
title: USB Mass Storage Kernel Module Load via Auditd
id: 7c4a2f18-9b3e-4d5a-8f1c-6e2d0a9b7c3f
status: experimental
description: >
    TTP/behavioral detection: detects loading of usb_storage or uas kernel
    modules via Linux auditd. Module loading is a universal precondition for
    CVE-2026-98232 (USB2Shell) but also occurs on every legitimate USB storage
    connection. Deploy only on systems where USB mass storage is explicitly
    prohibited (hardened servers, kiosks, locked-down endpoints).
references:
    - https://usb2shell.com/
    - https://thehackernews.com/2026/12/usb2shell-linux-kernel-flaw-lets.html
    - https://kernel.googlesource.com/pub/scm/linux/security/vulns/%2B/c235e20e44289ffce76b52cadddacecf2ca610cc/cve/published/2026/CVE-2026-98232.mbox
author: Actioner
date: 2026/12/02
tags:
    - attack.t1200
    - attack.t1068
logsource:
    product: linux
    service: auditd
detection:
    selection:
        type: KERN_MODULE
        name:
            - 'usb_storage'
            - 'uas'
    condition: selection
falsepositives:
    - Legitimate USB mass storage device connections on workstations
    - System startup loading USB storage modules where USB storage is expected
    - Any environment where USB drives are routinely used
level: low
```

### Sigma: USB Storage Module Load via Modprobe

<!-- revision: relabeled TTP/behavioral, downgraded confidence to low, Sigma level to low; added filter for modprobe -r (module removal) FP per critic -->
TTP/behavioral detection: fires when the kernel invokes `modprobe` to load a USB storage driver, a universal precondition for this exploit that also occurs on every legitimate USB plug-in. Useful only on systems where USB mass storage is explicitly prohibited.
**Status:** compile ✅ compiles · confidence: low
**Caveat:** This rule detects normal USB activity; deploy only where USB mass storage policy forbids it. The `CommandLine|endswith: ' uas'` pattern also matches `modprobe -r uas` (module removal); a `filter_removal` condition excludes `-r` and `--remove` invocations.
<!-- audit: sigma check exit 0 (excluding attacktag — MITRE API unreachable, tags valid). splunk convert exit 0. log_scale convert exit 0. process_creation on Linux — no fitting pipeline for schema mapping. CommandLine|endswith " uas" uses leading space to avoid substring FPs (e.g., "acpiphp_ibm_uas"). Values are real, not defanged. -->
```yaml
title: USB Storage Module Load via Modprobe
id: 3e8b1a4f-7d2c-4e9a-b5f6-1c0d8a3e9b2f
status: experimental
description: >
    TTP/behavioral detection: detects the kernel invoking modprobe to load the
    usb_storage or uas driver modules. Module loading is a universal precondition
    for CVE-2026-98232 (USB2Shell) but also occurs on every legitimate USB storage
    connection. Deploy only on systems where USB mass storage is explicitly
    prohibited. A filter excludes modprobe -r/--remove (module removal) to reduce
    false positives.
references:
    - https://usb2shell.com/
    - https://thehackernews.com/2026/12/usb2shell-linux-kernel-flaw-lets.html
    - https://kernel.googlesource.com/pub/scm/linux/security/vulns/%2B/c235e20e44289ffce76b52cadddacecf2ca610cc/cve/published/2026/CVE-2026-98232.mbox
author: Actioner
date: 2026/12/02
tags:
    - attack.t1200
    - attack.t1068
logsource:
    category: process_creation
    product: linux
detection:
    selection_process:
        Image|endswith: '/modprobe'
    selection_module:
        CommandLine|endswith:
            - 'usb_storage'
            - 'usb-storage'
            - ' uas'
    filter_removal:
        CommandLine|contains:
            - ' -r '
            - ' --remove '
    condition: selection_process and selection_module and not filter_removal
falsepositives:
    - Legitimate USB mass storage device connections
    - System boot or manual module loading for USB storage
    - Any environment where USB drives are routinely used
level: low
```

### Snort: N/A

No network indicators. This is a local kernel exploit via physical USB access.

### Suricata: N/A

No network indicators. This is a local kernel exploit via physical USB access.

### YARA: N/A

No file-level indicators (no malware binary, dropped files, or distinctive file strings).

## Lessons Learned

1. **Pre-authentication attack surface:** The kernel's automatic device enumeration at USB plug-in creates an attack surface that operates before any login or policy enforcement. Organizations should not rely on login screens, screen locks, or USB mount policies to protect against USB-based kernel exploits.

2. **USB allow-listing is essential for hardened environments:** Systems with physical exposure (kiosks, terminals, embedded devices) should deploy USBGuard or `authorized_default=0` as a defense-in-depth measure, not just rely on kernel patching.

3. **Single-byte primitives are exploitable:** The one-byte write primitive in `scsi_cdl_enable()` was sufficient for a full root exploit chain. Even seemingly limited memory corruption bugs in the kernel can be weaponized.

4. **AI-assisted vulnerability discovery:** Google's Sashiko AI code-review system independently flagged this bug, illustrating the growing role of AI in vulnerability detection. However, the researchers note the exploit itself was human-written.

5. **Distribution version numbers are unreliable indicators:** Vendors backport fixes without changing the visible version number. The researchers' checker script acknowledges this limitation. Verify fix status against vendor-specific advisories, not upstream version comparisons.

## Sources

<!-- Every source MUST be a markdown link [Name](URL). A source without a URL is a bug. -->

- [The Hacker News - USB2Shell](https://thehackernews.com/2026/12/usb2shell-linux-kernel-flaw-lets.html) — primary news reporting with overview of vulnerability, impact, and mitigation
- [Drivesec USB2Shell Technical Write-up](https://usb2shell.com/) — researchers' detailed technical analysis, exploit methodology, and affected version list
- [Linux Kernel Security Advisory (CVE-2026-98232)](https://kernel.googlesource.com/pub/scm/linux/security/vulns/%2B/c235e20e44289ffce76b52cadddacecf2ca610cc/cve/published/2026/CVE-2026-98232.mbox) — official kernel vulnerability advisory with affected commits and fix details
- [Upstream Fix Commit 3d676e458fe0](https://git.kernel.org/stable/c/3d676e458fe0c566f5a62753dc696b6a862fc412) — the kernel commit that fixes the vulnerability by validating MODE SENSE lengths
- [Debian Security Tracker - CVE-2026-98232](https://security-tracker.debian.org/tracker/CVE-2026-98232) — Debian fix status across releases (DSA-6568-1, DLA-4850-1)
- [CVE Record - CVE-2026-98232](https://www.cve.org/CVERecord?id=CVE-2026-98232) — official CVE entry
- [Google Sashiko Retrospective](https://cloud.google.com/blog/products/application-development/lessons-from-building-sashiko-an-agentic-code-review-system) — AI code review system that also flagged this bug

---
*Report generated by Actioner*
