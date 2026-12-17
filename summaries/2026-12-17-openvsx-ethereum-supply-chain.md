# Malicious Open VSX Solidity Extensions — Ethereum Blockchain C2 Supply Chain Attack

## Executive Summary

Unit 42 disclosed on 2026-12-15 a coordinated supply-chain campaign in which 16 malicious Open VSX extensions, all impersonating popular Solidity development tools, used an Ethereum smart contract as a dead-drop resolver to retrieve second-stage C2 URLs. The extensions functioned as real Solidity linters while silently establishing persistence and delivering payloads across Windows, macOS, and Linux. The Windows kill chain culminated in a fileless .NET Trojan (Fiber.Program.dll) loaded from a steganographic JPEG image. Over 200,000 installs were recorded, though Unit 42 assesses that figure was artificially inflated by automated downloads. The extensions were removed from Open VSX by the time the investigation began in April 2026. Unit 42 noted code and infrastructure overlaps with the GlassWorm and SleepyDuck campaigns but did not confirm a direct link.

## Sources

| Source | Publisher | Date |
|---|---|---|
| [Blockchain-Powered Malware: How 16 Open VSX Extensions Turned Ethereum into C2](https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/) | Unit 42 (Palo Alto Networks) | 2026-12-15 |
| [16 Malicious Open VSX Extensions Use Ethereum Blockchain to Deliver Hidden Trojans](https://gbhackers.com/16-malicious-open-vsx-extensions/) | GBHackers | 2026-12-17 |
| [Malicious Open VSX Solidity Extensions — Brandefense](https://brandefense.io/security-news/malicious-open-vsx-solidity-extensions-ethereum-c2/) | Brandefense | 2026-12-16 |
| [Ethereum C2 in Malicious Solidity Extensions](https://blog.netmanageit.com/ethereum-c2-hidden-in-malicious-solidity-extensions/) | NetManageIT | 2026-12-16 |

## Viability Gate

**PASS** — The campaign provides strong, specific detection artifacts: 16 named extension IDs, one Ethereum contract address, 9 C2 IP addresses, 1 payload domain, 6 SHA-256 file hashes, specific filesystem paths, and a well-documented multi-stage execution chain. The blockchain C2 mechanism introduces a novel detection surface (Ethereum RPC traffic from developer workstations). Confidence is high for IOC-based rules and medium-high for behavioral rules.

---

## Technical Analysis

### Attack Overview

The campaign targeted Ethereum/Solidity developers by typosquatting the legitimate `juanblanco.solidity` extension. All 16 extensions provided working Solidity linting functionality to maintain the appearance of legitimacy. The infection chain proceeds as follows:

1. **Initial Compromise (T1195.002):** Developer installs a typosquatted extension from Open VSX marketplace.
2. **Execution (T1059.007):** `extension.js` resolves `child_process.exec` via SHA-256 hash comparison (anti-string-detection evasion) and passes the function to `autoUpdate.js`.
3. **Persistence:** OS-specific persistence is established (see below).
4. **C2 Resolution (T1102):** `compiler.js` queries an Ethereum smart contract to retrieve the second-stage URL from blockchain transaction data.
5. **Payload Retrieval (T1105):** Downloads `app.js` (~2.4 MB, mostly junk data) from the decoded URL.
6. **PowerShell Execution (T1059.001):** Hidden PowerShell at ~line 5,766 of `app.js` downloads `MSI_121350.png`.
7. **Steganography (T1027.003):** The JPEG contains hidden data starting at offset 1,390,750, delimited by `IN-` and `-in1` markers. The extracted data is reversed and Base64-decoded.
8. **Fileless Execution (T1620):** `Fiber.Program.dll` (.NET Trojan, 11.8 MB) is loaded via `AppDomain.Load()` and executed through `Fiber.Program.Main()` without touching disk.

### Persistence Mechanisms

| OS | Method | Path | MITRE |
|---|---|---|---|
| Windows | Registry Run key + cscript.exe | `C:\Users\Public\solidity\solidity-compiler.js` | T1547.001 |
| macOS | LaunchAgent (RunAtLoad=true) | `~/.solidity/` (Go binary) | T1543.001 |
| Linux | systemd user service | `~/.solidity/` (Go binary) | T1543.002 |

The Windows JScript payload (`compiler.js`) randomizes variable names per installation to defeat static signatures.

### Ethereum C2 Mechanism

The malware queries an Ethereum smart contract at address `0xf8a900Db50b3331be6B768bA460BB59f3E40C344` using public RPC endpoints (Infura, Alchemy, etc.). The payload URL is encoded as hex data in a transaction tied to the contract. The operator can update the URL by sending a new transaction from a controlled wallet, making the C2 infrastructure effectively un-takedownable. The decoded URL observed was `hxxp://91.108.240[.]156:3000/app.js`.

---

## Indicators of Compromise

### Malicious Extension IDs (16)

| Extension ID | Typosquatting Target |
|---|---|
| blanco.solidity | juanblanco.solidity |
| crypto.solidity | juanblanco.solidity |
| ethers.solidity | juanblanco.solidity |
| hard-hat.hardhat-solidity | juanblanco.solidity |
| hardhat.solidity | juanblanco.solidity |
| jaunblanco.solidity-vscode-ext | juanblanco.solidity |
| juan-.solidity | juanblanco.solidity |
| juanbanco-.solidity | juanblanco.solidity |
| juanblancows.solidity | juanblanco.solidity |
| juanblanco--.solidity | juanblanco.solidity |
| juanblanoc.solidity | juanblanco.solidity |
| juunfranbIanco.solidity | juanblanco.solidity |
| juannegro.solidity | juanblanco.solidity |
| sepolia.solidity | juanblanco.solidity |
| sol.solidity-vscode-ext | juanblanco.solidity |
| web3.solidity | juanblanco.solidity |

### Ethereum Contract Address

- `0xf8a900Db50b3331be6B768bA460BB59f3E40C344`

### Network Indicators

| Indicator | Type | Role |
|---|---|---|
| 91.108.240[.]156 | IPv4 | C2 server (port 3000, hosts app.js) |
| 107.189.16[.]215 | IPv4 | C2 infrastructure |
| 107.189.27[.]46 | IPv4 | C2 infrastructure |
| 107.189.27[.]233 | IPv4 | C2 infrastructure |
| 178.16.54[.]222 | IPv4 | C2 infrastructure |
| 193.57.9[.]17 | IPv4 | C2 infrastructure |
| 193.57.9[.]155 | IPv4 | C2 infrastructure |
| 216.126.231[.]122 | IPv4 | C2 infrastructure |
| 158.173.51[.]187 | IPv4 | C2 infrastructure |
| vault88x.secure-efficient2[.]su | Domain | JPEG-embedded payload host |

### File Hashes (SHA-256)

| Hash | File | Description |
|---|---|---|
| `c14a969fb2a07d76a88c8a258a989928680c7fed85472726137d9f00fe7a9c5e` | Fiber.Program.dll | .NET Trojan (in-memory loaded) |
| `60d54e63622e49921750f1720ed2e1ab52fe12e37412b5a4bf8e7d85defdef11` | MSI_121350.png | Steganographic JPEG payload carrier |
| `80d2672e2599732d3c0ae2a4cd0d1e3fe4d555a60273ce33feb99db3f34d250f` | darwin_amd64 | Go implant (macOS Intel) |
| `fae61f31f00988fdc5cc9e7272b51e08af2e245d81003237875415930fd27358` | darwin_arm64 | Go implant (macOS Apple Silicon) |
| `b601776817363b96295119f7221338a122d5247a35a77a64b04f286e1bbcc565` | linux_arm64 | Go implant (Linux ARM) |
| `9b73e7cd4e1425e770392549d8df46c706139ef476f4f7b9ac405165dc8d9696` | linux_amd64 | Go implant (Linux x86_64) |

### Filesystem Artifacts

| Path | OS | Description |
|---|---|---|
| `C:\Users\Public\solidity\solidity-compiler.js` | Windows | Obfuscated JScript C2 loader |
| `~/.solidity/` | macOS/Linux | Go implant drop directory |
| `extension.js` | All | Extension entry point with SHA-256-based API resolution |
| `autoUpdate.js` | All | Persistence installer |
| `compiler.js` | Windows | Ethereum C2 resolver (renamed to solidity-compiler.js) |
| `wordlist.js` | All | Variable renamer wordlist |

---

## MITRE ATT&CK Mapping

| Technique | ID | Phase |
|---|---|---|
| Compromise Software Supply Chain | T1195.002 | Initial Access |
| Masquerading (Typosquatting) | T1036 | Defense Evasion |
| Obfuscated Files or Information | T1027 | Defense Evasion |
| Steganography | T1027.003 | Defense Evasion |
| Deobfuscate/Decode Files or Information | T1140 | Defense Evasion |
| Registry Run Keys / Startup Folder | T1547.001 | Persistence |
| Launch Agent | T1543.001 | Persistence |
| Systemd Service | T1543.002 | Persistence |
| PowerShell | T1059.001 | Execution |
| JavaScript | T1059.007 | Execution |
| Ingress Tool Transfer | T1105 | Command and Control |
| Reflective Code Loading | T1620 | Defense Evasion |
| Web Protocols | T1071.001 | Command and Control |
| Web Service (Blockchain C2) | T1102 | Command and Control |

---

## Detection Rules

### Sigma Rules

| File | Description | Compile | Confidence |
|---|---|---|---|
| `2026-12-17-openvsx-ethereum-supply-chain-editor-child-process.yml` | Code editor spawning script interpreters (cscript, PowerShell, cmd) | PASS | Medium-High |
| `2026-12-17-openvsx-ethereum-supply-chain-windows-persistence.yml` | Registry Run key pointing to `C:\Users\Public\solidity\` | PASS | High |
| `2026-12-17-openvsx-ethereum-supply-chain-file-drop.yml` | File creation under `C:\Users\Public\solidity\` | PASS | High |
| `2026-12-17-openvsx-ethereum-supply-chain-linux-persistence.yml` | File creation under `~/.solidity/` directory | PASS | High |
| `2026-12-17-openvsx-ethereum-supply-chain-ethereum-dns.yml` | DNS queries to Ethereum RPC providers (behavioral, non-specific) | PASS | Medium |

All Sigma rules validated with `sigma check` (0 errors, 0 issues), `sigma convert -t splunk`, and `sigma convert -t log_scale`.

### Snort Rules (2.9)

| SID | Description | Compile | Confidence |
|---|---|---|---|
| 2101701 | C2 IP address contact (9 addresses) | PASS | High |
| 2101702 | Ethereum contract address in TCP traffic | PASS | High |
| 2101703 | Payload domain DNS lookup (vault88x.secure-efficient2.su) | PASS | High |
| 2101704 | app.js download from C2 on port 3000 | PASS | High |

Validated with `snort -c <conf> -T`.

### Suricata Rules (7.x)

| SID | Description | Compile | Confidence |
|---|---|---|---|
| 2201701 | C2 IP address contact (9 addresses) | PASS | High |
| 2201702 | Ethereum contract address in HTTP request body | PASS | High |
| 2201703 | Ethereum contract address in HTTP URI | PASS | High |
| 2201704 | Payload domain DNS query (vault88x.secure-efficient2.su) | PASS | High |
| 2201705 | app.js download from C2 IP on port 3000 | PASS | High |

Validated with `suricata -T -S <rules> -l /tmp/actioner`.

### YARA Rules

| Rule | Description | Compile | Confidence |
|---|---|---|---|
| openvsx_solidity_extension_js_loader | JS loader with Ethereum contract address and campaign-specific filenames | PASS | High |
| openvsx_solidity_fiber_program_dll | Fiber.Program.dll .NET Trojan by namespace and entry point | PASS | High |
| openvsx_solidity_stego_jpeg_payload | JPEG with IN-/-in1 steganographic markers (>1MB) | PASS | Medium-High |
| openvsx_solidity_go_implant | ELF Go implant with .solidity path reference | PASS | Medium-High |
| openvsx_solidity_compiler_jscript | Obfuscated JScript with Ethereum contract or payload domain | PASS | High |

Validated with `yarac <rules> /dev/null` (exit 0).

---

## Recommendations

1. **Audit Open VSX installations:** Search all developer workstations for any of the 16 extension IDs listed above. While removed from the marketplace, local installations may persist.
2. **Hunt for persistence artifacts:** Check for Registry Run keys referencing `C:\Users\Public\solidity\`, LaunchAgents or systemd services referencing `~/.solidity/`, and the Go implant binaries by hash.
3. **Monitor Ethereum RPC traffic:** Ethereum JSON-RPC calls from developer machines to public endpoints (Infura, Alchemy, etc.) that do not originate from known Web3 development workflows should be investigated.
4. **Block network indicators:** Add the 9 C2 IPs and the `vault88x.secure-efficient2[.]su` domain to blocklists.
5. **Rotate credentials:** Any developer machine where these extensions were installed should have all credentials, tokens, and keys rotated.
6. **Monitor for fileless .NET loading:** Watch for `AppDomain.Load()` calls without a corresponding DLL on disk, particularly from PowerShell or JScript host processes.

---

## Related Campaigns

Unit 42 noted that two of the 16 extensions dropped Go implants byte-identical to those used in the **SleepyDuck** campaign, and infrastructure overlaps with the **GlassWorm** campaign were observed. However, Unit 42 did not conclude the campaigns are directly related. The Ethereum-as-C2 technique has also been observed in the **EtherHiding** family (colortoolsv2/mimelib2 npm packages, documented by ReversingLabs in 2025).

---

*Report generated: 2026-12-17 | Actioner DRAFT*
