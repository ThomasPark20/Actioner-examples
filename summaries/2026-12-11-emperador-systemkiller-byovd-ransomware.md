# Technical Analysis Report: Emperador Ransomware & SystemKiller BYOVD (2026-12-11)

> **DRAFT** -- Automated analysis generated 2026-12-11. All IOCs defanged. Verify hashes against Symantec primary report before operationalizing.

---

## Executive Summary

The **Emperador** ransomware group (tracked by Symantec as **Imperialis**) has emerged as a significant threat actor since August 2026, claiming over 60 victims globally including an $80 million ransom demand against Nestle. On December 9, 2026, Symantec's Threat Hunter Team published research detailing the group's custom **SystemKiller** tool -- a Bring-Your-Own-Vulnerable-Driver (BYOVD) utility that exploits the Microsoft-signed **KSLDriver.sys** kernel driver to terminate security software from 30+ vendors in a single execution step. The tool is a modified version of the open-source DefenderKiller project. The group's Rust-based encryptor employs ChaCha20 encryption with hardcoded keys and targets both Windows and Linux environments. Symantec observed the group breach a financial services firm in Asia and pivot to an affiliated high-tech manufacturer, staging near-simultaneous encryption at both organizations.

---

## Background

### Threat Actor Profile

| Attribute | Detail |
|---|---|
| **Group Name** | Emperador (self-designation) |
| **Tracking Name** | Imperialis (Symantec) |
| **Active Since** | August 2026 (approximate) |
| **Claimed Victims** | 63+ (per data leak site, unverified) |
| **Model** | Ransomware-as-a-Service (RaaS), double extortion |
| **Notable Claims** | Nestle ($80M demand, unconfirmed) |
| **Likely Origin** | CIS-region based (assessed low confidence, based on country exclusion list) |
| **AI Indicators** | Scripts show patterns consistent with AI-assisted development (not conclusive) |

### Disclosure Timeline

- **August 2026**: Earliest known Emperador activity
- **October 25, 2026**: LocalAccountTokenFilterPolicy modified across ~98 machines at financial firm
- **November 8, 2026**: PowerShell scheduled tasks testing tunneling connectivity
- **November 12-13, 2026**: Near-simultaneous ransomware deployment at both victim organizations
- **December 9, 2026**: Symantec publishes research

---

## Technical Analysis

### 1. SystemKiller BYOVD Tool

SystemKiller is the group's primary defense evasion tool. It is derived from the open-source **DefenderKiller** project but includes several enhancements that Symantec describes as "a bit more clever" than the original.

#### Driver Exploitation Mechanism

Unlike typical BYOVD toolkits that pair a separate driver file with an executable, SystemKiller **bundles an XOR-encrypted copy of the vulnerable Microsoft-signed KSLDriver.sys driver within the executable itself**. The deployment sequence is:

1. The SystemKiller executable decrypts the embedded KSLDriver.sys using a 16-byte XOR key
2. The decrypted driver is written to a temporary folder on disk
3. A kernel-driver service named **SystemKiller** is created to load the driver
4. The **AllowedProcessName** registry value is set in the service configuration to authorize SystemKiller to issue commands to the driver
5. The tool walks a hardcoded list of 1,210 FNV-1a hashed process names, calling **ZwTerminateProcess()** through the driver for each match
6. Each termination is retried up to 3 times per process
7. The kill cycle repeats every 5 seconds
8. The `--kill-svc` option additionally disables and stops security services to prevent restart

#### Vulnerable Driver Details

| Property | Value |
|---|---|
| **Driver Name** | KSLDriver.sys |
| **Version** | 1.1.0013.0 |
| **Compile Timestamp** | September 2011 |
| **Signature** | Valid Microsoft signature |
| **Capability** | Kernel-mode process termination via IOCTL |
| **Device Path** | `\\Device\\KSLDriver` |

#### Operating Modes

SystemKiller supports four execution modes:
- **auto**: Automatic mode (default)
- **once**: Single pass through the process list
- **loop**: Continuous monitoring and termination
- **list**: Enumerate targeted processes

#### Targeted Security Vendors (30+)

Symantec resolved 138 of the 1,210 hashed process names, covering products from: Microsoft Defender, Symantec/Broadcom, CrowdStrike Falcon, SentinelOne, Sophos, ESET, Kaspersky, McAfee, Trellix, Trend Micro, Bitdefender, Qihoo 360, Tencent, Huorong, and others. The tool also targets the OllyDbg debugger. The remaining 1,072 entries are unresolved.

### 2. Emperador Ransomware Encryptor

| Property | Detail |
|---|---|
| **Language** | Rust |
| **Platforms** | Windows and Linux |
| **Algorithm** | ChaCha20 |
| **Key Management** | Hardcoded 32-byte key per build, random per-file nonce stored in footer |
| **Encryption Modes** | Header (first 4,096 bytes), partial, full |
| **Extension** | Random 15-character alphanumeric string per victim |
| **Claimed Speed** | 103.47 seconds per 100,000 files |

#### Pre-Encryption Actions

- Deletes shadow copies (`vssadmin delete shadows`)
- Removes backup catalogs (`wbadmin delete`)
- Disables system recovery (`bcdedit`)
- Clears Windows event logs
- Adds Microsoft Defender exclusions
- Disables Windows Firewall, Task Manager, Registry Editor, and Safe Mode boot
- Stops database, backup, Exchange, and VSS services
- Terminates 32+ named processes
- Encrypts network shares

#### Country Exclusion List

The encryptor skips systems in: Armenia, Azerbaijan, Belarus, Georgia, Kazakhstan, Kyrgyzstan, Moldova, Russia, Tajikistan, Turkmenistan, Ukraine, Uzbekistan.

#### Ransom Note

- Demands payment in Monero or Bitcoin
- Threatens publication of stolen data on dark web
- References customer lawsuits under privacy laws

### 3. Persistence Mechanisms

| Mechanism | Detail |
|---|---|
| **Registry Run Key** | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsUpdate` |
| **Scheduled Task** | `WUCache` -- runs as SYSTEM with 1,468-second delay |
| **LocalAccountTokenFilterPolicy** | Set to 1 on ~98 machines to enable remote local-admin and pass-the-hash |

### 4. Attack Chain and Lateral Movement

**Initial Access**: Unknown (edge-device CVE unconfirmed)

**Lateral Movement and Tooling**:
- Impacket-style smbexec, wmiexec, and atexec
- Chisel for network tunneling (observed at both victim organizations)
- NetBird and Cloudflare tunnel for persistent connectivity
- RemCom for remote execution (blocked at financial firm)
- BITSAdmin and Certutil for payload download
- Credential harvesting targeting browser data, DPAPI keys, PowerShell history, mRemoteNG, FileZilla, Jenkins, Zabbix, and GlobalProtect configurations
- SAM/SYSTEM/SECURITY registry hive dumping
- SYSVOL searching for iDRAC credentials
- Credential reuse: six usernames tested against GlobalProtect VPN, five credential pairs against PAN-OS management

---

## Indicators of Compromise

> All hashes and network indicators are defanged where applicable. Verify against Symantec's published IOC list before deploying.

### File Hashes (SHA-256)

#### SystemKiller Executables

| Hash | Known Filenames |
|---|---|
| `d336264a61c9931a4309b195b7c438884b3bdb367387ccd9970eb2b8760eda29` | systemkiller.exe, k1.exe, sk.exe, sk1.exe, sk_write_probe.exe |
| `e7ab5096638ae37fd4aff9fd88246545dc0114c2cfe196315cad697ab266f209` | ekd.exe |

#### Vulnerable Driver

| Hash | Filename |
|---|---|
| `d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645` | KSLDriver.sys (v1.1.0013.0) |

#### Emperador Ransomware Samples

| Hash | Notes |
|---|---|
| `46e1dbba4a2fecc48c5f9208b7af92fb37f5fa2f15a81a82c10b2ea79c838c09` | Encryptor sample |
| `697ee40f82162ad7564b783b448d5a5dfcc15831de33cddd259a06b87486e37e` | Encryptor sample |

### Network Indicators

| Type | Indicator (Defanged) |
|---|---|
| **Onion Domain** | `emprdr4p7iwlhpky33tswt3k2qdeljyjcdpoysabudmmrz4z32laexad[.]onion` |

### Host Artifacts

| Artifact | Detail |
|---|---|
| **Service Name** | SystemKiller |
| **Driver File** | KSLDriver.sys (dropped to temp directory) |
| **Executable Names** | systemkiller.exe, k1.exe, sk.exe, sk1.exe, sk_write_probe.exe, ekd.exe |
| **Registry Run Key** | `WindowsUpdate` under `CurrentVersion\Run` |
| **Scheduled Task** | `WUCache` (SYSTEM, 1468s delay) |
| **Registry Value** | `AllowedProcessName` in driver service key |
| **Device Object** | `\\Device\\KSLDriver` |

---

## MITRE ATT&CK Mapping

| Technique ID | Name | Context |
|---|---|---|
| **T1562.001** | Impair Defenses: Disable or Modify Tools | SystemKiller terminates 30+ vendor security processes |
| **T1543.003** | Create or Modify System Process: Windows Service | SystemKiller service created to load vulnerable driver |
| **T1068** | Exploitation for Privilege Escalation | BYOVD kernel driver exploitation for kernel-mode access |
| **T1486** | Data Encrypted for Impact | ChaCha20 ransomware encryption |
| **T1490** | Inhibit System Recovery | Shadow copy deletion, backup removal, recovery disabling |
| **T1489** | Service Stop | Stops database, backup, Exchange, VSS services |
| **T1547.001** | Boot or Logon Autostart Execution: Registry Run Keys | WindowsUpdate run key persistence |
| **T1053.005** | Scheduled Task/Job: Scheduled Task | WUCache scheduled task |
| **T1078.002** | Valid Accounts: Domain Accounts | Credential reuse across affiliated organizations |
| **T1003.002** | OS Credential Dumping: Security Account Manager | SAM/SYSTEM/SECURITY hive dumping |
| **T1555.003** | Credentials from Password Stores: Credentials from Web Browsers | Browser credential harvesting |
| **T1550.002** | Use Alternate Authentication Material: Pass the Hash | LocalAccountTokenFilterPolicy enabled |
| **T1572** | Protocol Tunneling | Chisel tunneling |
| **T1219** | Remote Access Software | NetBird, Cloudflare tunnel |
| **T1105** | Ingress Tool Transfer | BITSAdmin, Certutil payload downloads |
| **T1197** | BITS Jobs | BITSAdmin for payload staging |
| **T1059.001** | Command and Scripting Interpreter: PowerShell | PowerShell reconnaissance and task scheduling |
| **T1059.003** | Command and Scripting Interpreter: Windows Command Shell | Batch execution |
| **T1021.002** | Remote Services: SMB/Windows Admin Shares | Impacket smbexec lateral movement |
| **T1047** | Windows Management Instrumentation | Impacket wmiexec |
| **T1112** | Modify Registry | AllowedProcessName, LocalAccountTokenFilterPolicy |
| **T1140** | Deobfuscate/Decode Files or Information | XOR-encrypted driver decryption |

---

## Detection Rules

### Sigma Rules

#### 1. SystemKiller BYOVD - KSLDriver.sys Vulnerable Driver Load

Detects loading of the vulnerable KSLDriver.sys driver by hash or filename, the primary defense evasion vector for SystemKiller.

```yaml
title: SystemKiller BYOVD - KSLDriver.sys Vulnerable Driver Load
id: 8a3f1c2d-4e5b-6a7c-9d0e-1f2a3b4c5d6e
status: experimental
description: Detects the loading of the vulnerable Microsoft-signed KSLDriver.sys driver abused by SystemKiller BYOVD tool used by Emperador ransomware group
references:
    - https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/
    - https://intel.threadlinqs.com/threat/TL-2026-7777
author: CTI Analysis
date: 2026-12-11
tags:
    - attack.defense_evasion
    - attack.t1562.001
    - attack.t1543.003
logsource:
    category: driver_load
    product: windows
detection:
    selection_hash:
        Hashes|contains:
            - 'd5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645'
    selection_name:
        ImageLoaded|endswith: '\KSLDriver.sys'
    condition: selection_hash or selection_name
falsepositives:
    - Legitimate use of the KSLDriver.sys driver in older Windows Defender installations
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

#### 2. SystemKiller Service Installation

Detects creation of the SystemKiller kernel driver service or service creation referencing KSLDriver.

```yaml
title: SystemKiller Service Installation
id: 9b4f2d3e-5f6c-7b8d-0e1f-2a3b4c5d6e7f
status: experimental
description: Detects the creation of the SystemKiller service used by the Emperador ransomware group to load a vulnerable kernel driver for security tool termination
references:
    - https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/
    - https://intel.threadlinqs.com/threat/TL-2026-7777
author: CTI Analysis
date: 2026-12-11
tags:
    - attack.defense_evasion
    - attack.t1543.003
    - attack.t1562.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_sc:
        Image|endswith:
            - '\sc.exe'
        CommandLine|contains|all:
            - 'create'
            - 'SystemKiller'
    selection_service_name:
        CommandLine|contains|all:
            - 'create'
            - 'type='
            - 'kernel'
            - 'KSLDriver'
    condition: selection_sc or selection_service_name
falsepositives:
    - Unlikely in production environments
level: high
```

<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

#### 3. SystemKiller Tool Execution Indicators

Detects execution of SystemKiller based on known binary names and the `--kill-svc` command-line flag.

```yaml
title: SystemKiller Tool Execution Indicators
id: 0c5a3e4f-6a7d-8c9e-1f2a-3b4c5d6e7f8a
status: experimental
description: Detects execution of the SystemKiller BYOVD tool based on known executable names and command-line arguments used by the Emperador ransomware group
references:
    - https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/
    - https://intel.threadlinqs.com/threat/TL-2026-7777
author: CTI Analysis
date: 2026-12-11
tags:
    - attack.defense_evasion
    - attack.t1562.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_names:
        Image|endswith:
            - '\systemkiller.exe'
            - '\sk.exe'
            - '\sk1.exe'
            - '\k1.exe'
            - '\sk_write_probe.exe'
            - '\ekd.exe'
    selection_args:
        CommandLine|contains:
            - '--kill-svc'
    condition: selection_names or selection_args
falsepositives:
    - Legitimate software with matching filenames is unlikely but possible for generic names like sk.exe
level: medium
```

<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

#### 4. Emperador Ransomware Persistence Indicators

Detects the WindowsUpdate run key and WUCache scheduled task used for persistence.

```yaml
title: Emperador Ransomware Persistence Indicators
id: 1d6b4f5a-7b8e-9d0f-2a3b-4c5d6e7f8a9b
status: experimental
description: Detects persistence mechanisms used by the Emperador ransomware group including the WindowsUpdate run key and WUCache scheduled task
references:
    - https://intel.threadlinqs.com/threat/TL-2026-7777
    - https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/
author: CTI Analysis
date: 2026-12-11
tags:
    - attack.persistence
    - attack.t1547.001
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_schtasks:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains|all:
            - '/create'
            - 'WUCache'
    selection_reg:
        Image|endswith: '\reg.exe'
        CommandLine|contains|all:
            - 'add'
            - 'WindowsUpdate'
            - 'CurrentVersion\Run'
    condition: selection_schtasks or selection_reg
falsepositives:
    - Legitimate Windows Update components using similar naming
level: medium
```

<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

#### 5. Emperador Ransomware Recovery Sabotage

Detects shadow copy deletion, backup removal, and recovery disabling consistent with Emperador pre-encryption behavior.

```yaml
title: Emperador Ransomware Recovery Sabotage
id: 2e7c5a6b-8c9f-0e1a-3b4c-5d6e7f8a9b0c
status: experimental
description: Detects shadow copy deletion, backup catalog removal, and system recovery disabling consistent with Emperador ransomware pre-encryption behavior
references:
    - https://intel.threadlinqs.com/threat/TL-2026-7777
    - https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/
author: CTI Analysis
date: 2026-12-11
tags:
    - attack.impact
    - attack.t1490
logsource:
    category: process_creation
    product: windows
detection:
    selection_vssadmin:
        Image|endswith: '\vssadmin.exe'
        CommandLine|contains|all:
            - 'delete'
            - 'shadows'
    selection_wbadmin:
        Image|endswith: '\wbadmin.exe'
        CommandLine|contains: 'delete'
    selection_bcdedit:
        Image|endswith: '\bcdedit.exe'
        CommandLine|contains:
            - 'recoveryenabled'
            - 'safeboot'
    condition: selection_vssadmin or selection_wbadmin or selection_bcdedit
falsepositives:
    - System administrators performing legitimate backup management
level: medium
```

<!-- audit: sigma convert --without-pipeline -t splunk => exit 0; sigma convert --without-pipeline -t log_scale => exit 0 -->

### YARA Rules

#### 1. SystemKiller BYOVD Tool

Detects the SystemKiller binary based on embedded strings related to driver loading, service creation, and kill-service functionality.

```yara
rule SystemKiller_BYOVD_Tool
{
    meta:
        description = "Detects SystemKiller BYOVD tool used by Emperador ransomware group based on known file hashes and string patterns"
        author = "CTI Analysis"
        date = "2026-12-11"
        reference = "https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/"
        hash1 = "d336264a61c9931a4309b195b7c438884b3bdb367387ccd9970eb2b8760eda29"
        hash2 = "e7ab5096638ae37fd4aff9fd88246545dc0114c2cfe196315cad697ab266f209"

    strings:
        $s1 = "SystemKiller" ascii wide
        $s2 = "--kill-svc" ascii
        $s3 = "KSLDriver" ascii wide
        $s4 = "AllowedProcessName" ascii wide
        $driver = "KSLDriver.sys" ascii wide
        $mode1 = "--mode" ascii
        $mode2 = "auto" ascii
        $mode3 = "loop" ascii
        $mode4 = "once" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        (
            ($s1 and $driver) or
            ($s2 and $s3) or
            ($s1 and $s4) or
            (3 of ($s*)) or
            ($s1 and 2 of ($mode*))
        )
}
```

<!-- audit: yarac yara_systemkiller.yar /dev/null => exit 0 -->

#### 2. KSLDriver Vulnerable Driver

Detects the vulnerable KSLDriver.sys binary based on driver name, version, and device path strings.

```yara
rule KSLDriver_Vulnerable_Driver
{
    meta:
        description = "Detects the vulnerable KSLDriver.sys driver abused by SystemKiller and other BYOVD tools"
        author = "CTI Analysis"
        date = "2026-12-11"
        reference = "https://intel.threadlinqs.com/threat/TL-2026-7777"
        hash1 = "d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645"

    strings:
        $driver_name = "KSLDriver" ascii wide
        $version = "1.1.0013.0" ascii wide
        $ioctl1 = "\\Device\\KSLDriver" ascii wide
        $ms_sign = "Microsoft Windows" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 1MB and
        $driver_name and
        ($version or $ioctl1) and
        $ms_sign
}
```

<!-- audit: yarac yara_systemkiller.yar /dev/null => exit 0 -->

#### 3. Emperador Ransomware Encryptor

Detects the Emperador Rust-based encryptor based on string combinations referencing the group name, ChaCha20, and recovery sabotage commands.

```yara
rule Emperador_Ransomware_Encryptor
{
    meta:
        description = "Detects Emperador ransomware encryptor based on behavioral strings and Rust binary patterns"
        author = "CTI Analysis"
        date = "2026-12-11"
        reference = "https://intel.threadlinqs.com/threat/TL-2026-7777"
        hash1 = "46e1dbba4a2fecc48c5f9208b7af92fb37f5fa2f15a81a82c10b2ea79c838c09"
        hash2 = "697ee40f82162ad7564b783b448d5a5dfcc15831de33cddd259a06b87486e37e"

    strings:
        $ransom1 = "emperador" ascii wide nocase
        $ransom2 = "emprdr" ascii wide nocase
        $crypto1 = "chacha20" ascii wide nocase
        $recovery1 = "vssadmin delete shadows" ascii wide nocase
        $recovery2 = "wbadmin delete" ascii wide nocase
        $recovery3 = "bcdedit" ascii wide
        $rust1 = ".cargo" ascii
        $rust2 = "rustc" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            (1 of ($ransom*) and $crypto1) or
            (1 of ($ransom*) and 2 of ($recovery*)) or
            ($crypto1 and 2 of ($recovery*) and 1 of ($rust*))
        )
}
```

<!-- audit: yarac yara_systemkiller.yar /dev/null => exit 0 -->

### Suricata Rules

#### 1-3. Emperador Onion Domain Network Detection

Detects network traffic referencing the Emperador data leak/C2 onion domain via TLS SNI, HTTP host header, and DNS query.

```
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"EMPERADOR Ransomware Tor C2 Communication - Onion Domain in TLS SNI"; flow:established,to_server; tls.sni; content:"emprdr4p7iwlhpky33tswt3k2qdeljyjcdpoysabudmmrz4z32laexad"; nocase; reference:url,cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/; classtype:trojan-activity; sid:2200001; rev:1;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"EMPERADOR Ransomware Tor C2 Communication - Onion Domain in HTTP Host"; flow:established,to_server; http.host; content:"emprdr4p7iwlhpky33tswt3k2qdeljyjcdpoysabudmmrz4z32laexad"; reference:url,cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/; classtype:trojan-activity; sid:2200002; rev:1;)

alert dns $HOME_NET any -> any any (msg:"EMPERADOR Ransomware DNS Lookup for Onion Domain"; dns.query; content:"emprdr4p7iwlhpky33tswt3k2qdeljyjcdpoysabudmmrz4z32laexad"; nocase; reference:url,intel.threadlinqs.com/threat/TL-2026-7777; classtype:trojan-activity; sid:2200003; rev:1;)
```

<!-- audit: suricata -T -S suricata_emperador.rules -l /tmp/actioner => "Configuration provided was successfully loaded. Exiting." exit 0 -->

---

## Defensive Recommendations

1. **Enable Microsoft Vulnerable Driver Blocklist** (DriverSiPolicy.p7b) or HVCI to prevent loading of known vulnerable drivers including KSLDriver.sys
2. **Implement Windows Defender Application Control (WDAC)** to restrict kernel driver loading to approved, non-vulnerable drivers
3. **Monitor for service creation events** (Windows Event ID 7045) referencing "SystemKiller" or kernel-type services loading unsigned/vulnerable drivers
4. **Alert on driver_load events** matching KSLDriver.sys by hash or filename
5. **Enforce MFA and restrict source IPs** for VPN (GlobalProtect) and firewall management (PAN-OS) interfaces
6. **Use separate credentials** between affiliated organizations to prevent lateral pivot
7. **Monitor for mass process termination** of security agent processes, particularly from non-standard parent processes
8. **Alert on scheduled tasks** named WUCache and registry run keys named WindowsUpdate created outside of normal Windows Update processes
9. **Deploy the IOC hashes** to EDR/AV allow-block lists and network monitoring tools
10. **Hunt for Chisel, NetBird, and Cloudflare tunnel** artifacts in environments

---

## Sources

- [Emerging ransomware gang uses custom tool to take out security software - CyberScoop](https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/) (Tim Starks, December 9, 2026)
- [Emperador Ransomware (Imperialis) Pivots from Asian Financial Firm to Affiliated Manufacturer - Threadlinqs](https://intel.threadlinqs.com/threat/TL-2026-7777) (Threat intelligence report with detailed IOCs and timeline)
- [Emperador Ransomware Uses SystemKiller and Microsoft-Signed Driver to Target Security Tools - WindowsForum](https://windowsforum.com/news/emperador-ransomware-uses-systemkiller-and-microsoft-signed-driver-to-target-security-tools.456070/)
- [Emperador Ransomware Uses SystemKiller to Disable Security Software From 30 Vendors - CybersecurityNews](https://cybersecuritynews.com/emperador-ransomware-uses-systemkiller/)
- [Emperador Ransomware Uses Microsoft-Signed SystemKiller Tool - GazeWire](https://gazewire.com/technology-innovation/cybersecurity/emperador-ransomware-deploys-microsoft-signed-tool-to-disable-30-security-vendors)
- [Kill the Guard First: How Emperador's SystemKiller Switches Off Your Security - QUE.com](https://que.com/kill-the-guard-first-how-emperadors-systemkiller-switches-off-your-security-and-why-a-paris-clinic-cancelled-150-surgeries/)
- [Imperialis' Emperador Ransomware: Encryption Prepared at Two Affiliates - DEV Community](https://dev.to/anoymask/imperialis-emperador-ransomware-encryption-prepared-at-two-affiliates-credential-reuse-attempted-1deh)

---

*Report generated 2026-12-11. DRAFT status -- requires peer review before distribution. IOC hashes sourced from secondary reporting of Symantec research; verify against Symantec's primary IOC publication before operationalizing in detection infrastructure.*
