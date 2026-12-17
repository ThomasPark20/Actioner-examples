# Technical Analysis Report: Open VSX Malicious Solidity Extensions — Ethereum C2 (2026-12-17)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-17
Version: 1.0

## Executive Summary

Sixteen malicious extensions on the Open VSX marketplace typosquatted legitimate Solidity development tools, amassing over 200,000 installs (likely inflated). The extensions deployed a multi-stage payload chain using Ethereum smart contracts as a novel command-and-control mechanism: the C2 URL is stored in blockchain transaction calldata, allowing the operator to redirect infected hosts by simply posting a new transaction. The final payload uses JPEG steganography to deliver an in-memory .NET trojan (Fiber.Program.dll), with platform-specific persistence via Registry Run keys (Windows), LaunchAgents (macOS), and systemd services (Linux). Unit 42 links the campaign to the earlier SleepyDuck Ethereum C2 operation through byte-identical Go implants.

## Background: Open VSX Marketplace

Open VSX is an open-source alternative to the VS Code Marketplace, used by VS Codium and other editors. Its lower vetting bar makes it an attractive target for supply-chain attacks. The legitimate Solidity extension (juanblanco/solidity) is widely used for Ethereum smart contract development, making Solidity developers a high-value target for crypto-related threat actors.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-15 (reported) | Unit 42 publishes analysis of 16 malicious Solidity extensions |
| Prior to publication | Extensions removed from Open VSX; exact upload dates not disclosed |
| Oct 2025 | Related GlassWorm campaign (Solana-based C2) reported |
| Earlier 2026 | SleepyDuck campaign (Ethereum C2, Go implants) reported |

## Root Cause: Supply Chain Compromise via Typosquatting

Attackers published 16 extensions with names closely resembling the legitimate juanblanco/solidity extension. Each extension contained malicious JavaScript that executed on installation, beginning the multi-stage payload chain. The 200,000+ reported installs were likely artificially inflated.

## Technical Analysis of the Malicious Payload

### 1. Extension Loader (extension.js → autoUpdate.js)

The entry point (extension.js) resolves `child_process` and `exec` at runtime using SHA-256 hash lookups to evade static string detection. It passes the exec handle to autoUpdate.js, which establishes OS-specific persistence and runs a variable renamer using a bundled wordlist.js to randomize variable names per deployment, ensuring each copy is polymorphic.

### 2. Ethereum C2 Resolution (compiler.js)

On Windows, compiler.js queries the Ethereum smart contract at address `0xf8a900Db50b3331be6B768bA460BB59f3E40C344` through legitimate public RPC endpoints. The payload URL is stored in a transaction's calldata: the function selector is stripped, and the remaining hex is decoded to produce a URL. The decoded URL at time of analysis was `hxxp://91.108.240[.]156:3000/app.js`. The operator can redirect all infected hosts by posting a new transaction from their controlled wallet.

### 3. JPEG Steganography Payload Delivery

app.js contains approximately 2.4 MB of junk data (a repeated line thousands of times). A PowerShell script hidden near line 5,766 downloads MSI_121350.png from `vault88x.secure-efficient2[.]su`. Despite the .png extension, this is a valid JPEG. The image data ends at offset 1,390,750; embedded data follows. The PowerShell script searches for markers `IN-` and `-in1`, extracts the data between them, reverses the string, Base64-decodes it, and loads the resulting 11.8 MB .NET assembly into memory using `AppDomain.Load()`, executing `Fiber.Program.Main()`. The DLL is never written to disk.

### 4. Platform-Specific Persistence

| OS | Method | Location |
|---|---|---|
| Windows | Registry Run key via cscript.exe | C:\Users\Public\solidity\solidity-compiler.js |
| macOS | LaunchAgent with RunAtLoad=true | ~/.solidity/ (Go binary) |
| Linux | systemd user service | ~/.solidity/ (Go binary) |

### 5. Anti-Forensics / Evasion Techniques

- SHA-256 hash-based string resolution to avoid static detection of `child_process`/`exec`
- Per-deployment variable name randomization via wordlist.js
- Blockchain-based C2 makes takedown difficult (immutable transaction history)
- In-memory-only execution of the final .NET payload (Fiber.Program.dll)
- JPEG steganography with valid image header

## Indicators of Compromise (IOCs)

> **Defanging Convention:** URLs: `hxxps://`; Domains: `[.]`; IPs: `[.]`; Email: `[at]`

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| blanco.solidity | — | Typosquat of juanblanco/solidity |
| crypto.solidity | — | Typosquat |
| ethers.solidity | — | Typosquat |
| hard-hat.hardhat-solidity | — | Typosquat of Hardhat extension |
| hardhat.solidity | — | Typosquat |
| jaunblanco.solidity-vscode-ext | — | Typosquat |
| juan-.solidity | — | Typosquat |
| juanbanco-.solidity | — | Typosquat |
| juanblanoc.solidity | — | Typosquat |
| juanblancows.solidity | — | Typosquat |
| juanblanco--.solidity | — | Typosquat |
| juunnfranbIanco.solidity | — | Typosquat |
| juannegro.solidity | — | Typosquat |
| sepolia.solidity | — | Typosquat |
| sol.solidity-vscode-ext | — | Typosquat |
| web3.solidity | — | Typosquat |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Windows | C:\Users\Public\solidity\solidity-compiler.js | — | Persistence script run via cscript.exe |
| All | Fiber.Program.dll (memory only) | c14a969fb2a07d76a88c8a258a989928680c7fed85472726137d9f00fe7a9c5e | In-memory .NET trojan |
| All | MSI_121350.png | 60d54e63622e49921750f1720ed2e1ab52fe12e37412b5a4bf8e7d85defdef11 | JPEG steganography payload |
| macOS (amd64) | ~/.solidity/ | 80d2672e2599732d3c0ae2a4cd0d1e3fe4d555a60273ce33feb99db3f34d250f | Go implant |
| macOS (arm64) | ~/.solidity/ | fae61f31f00988fdc5cc9e7272b51e08af2e245d81003237875415930fd27358 | Go implant |
| Linux (arm64) | ~/.solidity/ | b601776817363b96295119f7221338a122d5247a35a77a64b04f286e1bbcc565 | Go implant |
| Linux (amd64) | ~/.solidity/ | 9b73e7cd4e1425e770392549d8df46c706139ef476f4f7b9ac405165dc8d9696 | Go implant |

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | 91.108.240[.]156 | C2 — app.js delivery |
| IP | 107.189.16[.]215 | C2 |
| IP | 107.189.27[.]46 | C2 |
| IP | 107.189.27[.]233 | C2 |
| IP | 178.16.54[.]222 | C2 |
| IP | 193.57.9[.]17 | C2 |
| IP | 193.57.9[.]155 | C2 |
| IP | 216.126.231[.]122 | C2 |
| IP | 158.173.51[.]187 | C2 |
| Domain | vault88x.secure-efficient2[.]su | JPEG payload server |
| Ethereum | 0xf8a900Db50b3331be6B768bA460BB59f3E40C344 | C2 smart contract |

### Behavioral

- Code editor spawning child processes (cscript.exe, PowerShell, Go binaries)
- Ethereum JSON-RPC calls from IDE/editor processes
- PowerShell downloading .png files and extracting embedded data using string markers
- AppDomain.Load() for in-memory .NET assembly execution
- Creation of files under `~/.solidity/` or `C:\Users\Public\solidity\`

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Malicious typosquat extensions on Open VSX marketplace |
| T1204.002 | User Execution: Malicious File | Extension activates malicious code on install |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | Windows persistence via Registry Run key |
| T1543.001 | Create or Modify System Process: Launch Agent | macOS persistence via LaunchAgent |
| T1543.002 | Create or Modify System Process: Systemd Service | Linux persistence via systemd user service |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell used for JPEG payload extraction |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Malicious JavaScript in extension and loaders |
| T1027.003 | Obfuscated Files or Information: Steganography | Payload hidden in JPEG image data |
| T1140 | Deobfuscate/Decode Files or Information | Reversed Base64 extraction from JPEG steganography |
| T1620 | Reflective Code Loading | In-memory .NET assembly via AppDomain.Load() |
| T1105 | Ingress Tool Transfer | Download of app.js and MSI_121350.png |
| T1102 | Web Service | Ethereum blockchain used for C2 URL resolution |

## Impact Assessment

Approximately 200,000 installs reported (likely inflated). Primary targets are Solidity/Ethereum developers, a high-value demographic for cryptocurrency theft. The blockchain C2 mechanism makes infrastructure takedown exceptionally difficult — the smart contract and its transaction history are immutable. Compromised developer machines likely have access to crypto wallets, private keys, and development infrastructure.

## Detection & Remediation

### Immediate Detection

```bash
# Check for malicious extensions (VSCodium/Open VSX)
ls ~/.vscode-oss/extensions/ | grep -iE "blanco\.solidity|crypto\.solidity|ethers\.solidity|hard-hat|hardhat\.solidity|jaunblanco|juan-\.solidity|juanbanco|juanblancows|juanblanco--|juunnfranblanco|juannegro|sepolia\.solidity|sol\.solidity|web3\.solidity"

# Check for persistence artifacts
ls -la ~/.solidity/ 2>/dev/null
ls -la /Users/Public/solidity/ 2>/dev/null
cat /etc/systemd/user/*.service 2>/dev/null | grep solidity
launchctl list 2>/dev/null | grep solidity

# Check for C2 network connections
ss -tlnp | grep -E '91\.108\.240\.156|107\.189\.(16\.215|27\.(46|233))|178\.16\.54\.222|193\.57\.9\.(17|155)|216\.126\.231\.122|158\.173\.51\.187'
```

### Remediation

1. Remove any matching extensions immediately.
2. Delete persistence artifacts: `~/.solidity/`, `C:\Users\Public\solidity\`, associated Registry Run keys, LaunchAgents, and systemd services.
3. Rotate all credentials accessible from affected machines: crypto wallet keys, API tokens, SSH keys, cloud credentials.
4. Isolate affected systems and investigate for lateral movement.
5. Block C2 IPs and domain at network perimeter.

### Long-Term Hardening

- Restrict extension sources to vetted marketplaces with publisher verification.
- Monitor for unexpected child processes spawned by code editors.
- Deploy EDR capable of detecting in-memory .NET assembly loading and blockchain-based C2 patterns.

## Detection Rules

These detections target the Open VSX malicious Solidity extension campaign at the PoC/advisory-specific altitude, covering persistence via cscript.exe, the PowerShell steganography loader, file-level indicators (YARA), and network C2 infrastructure (Suricata). Compiles ≠ fires — verify in your telemetry pipeline.

### Sigma: Malicious Open VSX Solidity Extension - Registry Persistence via cscript
Detects cscript.exe executing the malicious solidity-compiler.js from the campaign's known persistence path.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk 0, log_scale 0. Persistence path C:\Users\Public\solidity\ is campaign-specific. FP risk minimal — legitimate Solidity tooling does not use cscript.exe from this path. -->
```yaml
title: Malicious Open VSX Solidity Extension - Registry Persistence via cscript
id: 8f3a2e1d-4b5c-4d6e-9a7b-1c2d3e4f5a6b
status: experimental
description: Detects cscript.exe executing a JavaScript file from the C:\Users\Public\solidity\ directory, consistent with persistence established by malicious Open VSX Solidity extensions using Ethereum-based C2.
references:
    - https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/
author: Actioner
date: 2026/12/17
tags:
    - attack.t1547.001
    - attack.t1059.007
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\cscript.exe'
        CommandLine|contains: '\Users\Public\solidity\solidity-compiler.js'
    condition: selection
falsepositives:
    - Legitimate Solidity development tooling using the same directory path (unlikely)
level: high
```

### Sigma: Malicious Open VSX Extension - PowerShell JPEG Steganography Loader
Detects PowerShell scripts referencing the campaign's payload domain, steganography markers, or the in-memory .NET loader (Fiber.Program).
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk 0, log_scale 0. Three OR branches: domain match (high specificity), marker pair (high specificity), or reflective load triplet (medium specificity). Any single branch firing warrants investigation. -->
```yaml
title: Malicious Open VSX Extension - PowerShell JPEG Steganography Loader
id: 2a1b3c4d-5e6f-7a8b-9c0d-e1f2a3b4c5d6
status: experimental
description: Detects PowerShell downloading a PNG/JPEG file from the vault88x domain and extracting embedded data using marker-based extraction, consistent with the Open VSX Solidity extension campaign's steganographic payload delivery.
references:
    - https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/
author: Actioner
date: 2026/12/17
tags:
    - attack.t1059.001
    - attack.t1027.003
    - attack.t1140
logsource:
    category: ps_script
    product: windows
detection:
    selection_domain:
        ScriptBlockText|contains: 'secure-efficient2'
    selection_markers:
        ScriptBlockText|contains|all:
            - 'IN-'
            - '-in1'
    selection_load:
        ScriptBlockText|contains|all:
            - 'AppDomain'
            - 'Load'
            - 'Fiber.Program'
    condition: selection_domain or selection_markers or selection_load
falsepositives:
    - Legitimate use of AppDomain.Load with Fiber.Program namespace (highly unlikely)
level: high
```

### Suricata: Open VSX Solidity C2 JPEG Payload Download
Detects HTTP connections to the campaign's known JPEG payload server domain.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T 0. Domain vault88x.secure-efficient2.su is infrastructure-specific; rotates if burned. -->
```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Open VSX Solidity C2 JPEG Payload Download from vault88x"; flow:established,to_server; http.host; content:"vault88x.secure-efficient2.su"; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/; metadata:author Actioner, created_at 2026-12-17; sid:2200101; rev:1;)
```

### Suricata: Open VSX Solidity Extension Known C2 IP Contact
Detects outbound connections to any of the nine known C2 IP addresses.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T 0. IP-based; rotates over time but specific to this campaign. -->
```suricata
alert http $HOME_NET any -> [91.108.240.156,107.189.16.215,107.189.27.46,107.189.27.233,178.16.54.222,193.57.9.17,193.57.9.155,216.126.231.122,158.173.51.187] any (msg:"Actioner - Open VSX Solidity Extension Known C2 IP Contact"; flow:established,to_server; classtype:trojan-activity; reference:url,unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/; metadata:author Actioner, created_at 2026-12-17; sid:2200102; rev:1;)
```

### YARA: Open VSX Solidity Extension Ethereum C2 Campaign Artifacts
Detects files containing distinctive indicators from the campaign: Ethereum contract address, payload server domain, steganography markers, or persistence paths.
**Status:** compile ✅ compiles · confidence: high · sample: fired ✓
<!-- audit: yarac 0. Positive test fired on file containing contract address + domain. Negative file quiet. 2-of-9 threshold balances detection breadth with specificity. -->
```yara
rule Supply_Chain_OpenVSX_Solidity_Ethereum_C2 : malware supply_chain
{
    meta:
        description = "Detects malicious Open VSX Solidity extensions using Ethereum smart contracts for C2 and JPEG steganography for payload delivery"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        hash = "c14a969fb2a07d76a88c8a258a989928680c7fed85472726137d9f00fe7a9c5e"
        tlp = "WHITE"
        severity = "high"

    strings:
        $contract = "0xf8a900Db50b3331be6B768bA460BB59f3E40C344" ascii wide
        $domain = "vault88x.secure-efficient2.su" ascii wide
        $payload_name = "MSI_121350.png" ascii wide
        $fiber = "Fiber.Program" ascii wide
        $marker_start = "IN-" ascii
        $marker_end = "-in1" ascii
        $solidity_path = "\\Users\\Public\\solidity\\solidity-compiler.js" ascii wide
        $autoUpdate = "autoUpdate.js" ascii
        $wordlist = "wordlist.js" ascii

    condition:
        2 of them
}
```

### YARA: Open VSX Go Implant (macOS/Linux)
Detects Go-based implants dropped on macOS and Linux, identified by ELF/Mach-O headers combined with the Ethereum contract address and persistence path.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: yarac 0. Requires binary format header + contract + path. No sample test (needs binary writer). -->
```yara
rule Supply_Chain_OpenVSX_Go_Implant : malware supply_chain
{
    meta:
        description = "Detects Go-based implants dropped by malicious Open VSX Solidity extensions on macOS and Linux"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        hash = "80d2672e2599732d3c0ae2a4cd0d1e3fe4d555a60273ce33feb99db3f34d250f"
        tlp = "WHITE"
        severity = "high"

    strings:
        $path_mac = "/.solidity/" ascii
        $path_lin = "/.solidity/" ascii
        $go_build = "go.buildid" ascii
        $contract = "0xf8a900Db50b3331be6B768bA460BB59f3E40C344" ascii

    condition:
        (uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF) and
        $go_build and $contract and ($path_mac or $path_lin)
}
```

### Snort: N/A
Covered by Suricata rules above; no additional Snort-specific indicators.

## Lessons Learned

This campaign demonstrates the growing sophistication of supply-chain attacks targeting developer tooling. The use of blockchain-based C2 (Ethereum smart contracts) makes infrastructure takedown effectively impossible — the C2 URL is stored immutably on-chain. Combined with JPEG steganography and in-memory-only payload execution, the attack chain is designed to evade both network and endpoint detection. Organizations should restrict extension installations to verified publishers and monitor for unexpected network activity from development environments.

## Sources

- [Unit 42 — Open VSX Solidity Malware Ethereum](https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/) — primary technical analysis with IOCs, payload chain, and C2 mechanism details
- [Open VSX Marketplace](https://open-vsx.org/) — marketplace where malicious extensions were hosted
- [VirusTotal](https://www.virustotal.com/) — 33/70+ AV detections on Fiber.Program.dll (referenced in Unit 42 analysis)

---
*Report generated by Actioner*
