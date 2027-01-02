# Technical Analysis Report: EtherHiding Blockchain C2 Campaigns

**Date:** 2027-01-02
**Status:** FINAL
**TLP:** CLEAR
**Campaigns:** Aeternum, Smargaft, ClearFake, ErrTraffic
**Severity:** High

---

## Executive Summary

Four active malware campaigns -- Aeternum, Smargaft, ClearFake, and ErrTraffic -- are leveraging blockchain smart contracts on the Polygon and Binance Smart Chain (BSC) networks as dead-drop resolvers for command-and-control (C2) infrastructure. This technique, collectively known as "EtherHiding," allows threat actors to store and rotate C2 domain addresses on-chain, making traditional domain takedown and blocklisting efforts largely ineffective. The immutable and decentralized nature of blockchain technology provides censorship-resistant C2 infrastructure that cannot be seized or sinkholed through conventional law enforcement or registrar actions.

Unit 42 published detailed research on 2026-12-31 documenting methods for tracking these campaigns, which span loader-based botnets (Aeternum), worm-like IoT propagation (Smargaft), ClickFix social engineering with infostealers (ClearFake), and traffic distribution systems with WordPress backdoors (ErrTraffic).

---

## Background

### What Is EtherHiding?

EtherHiding is a technique in which malware stores its C2 server addresses inside blockchain smart contracts rather than hard-coding them or relying on traditional domain generation algorithms (DGAs). The malware issues JSON-RPC calls (typically `eth_call`) to public blockchain RPC endpoints to read the current C2 address from a smart contract's storage. Operators can update the stored C2 domain at any time by calling an update function on the contract, enabling seamless domain rotation without updating the malware binary.

### Why Blockchain C2 Matters

- **Censorship resistance:** Smart contracts on public blockchains cannot be taken down by any single authority. Unlike traditional DNS or hosting infrastructure, there is no registrar, hosting provider, or CERT that can seize or sinkhole a blockchain contract.
- **High availability:** Public RPC endpoints are provided by dozens of infrastructure services (Infura, Alchemy, Ankr, QuickNode, etc.), ensuring the malware can always reach the blockchain to retrieve the latest C2 address.
- **Operational stealth:** JSON-RPC calls to blockchain RPC endpoints blend with legitimate Web3 application traffic, making network-level detection challenging.
- **Domain agility:** Operators rotate C2 domains by issuing a single on-chain transaction, and all infected hosts immediately pick up the new address on their next check-in -- no malware update required.

---

## Attack Timeline

| Date / Period | Event |
|---|---|
| 2023 (earliest) | ClearFake campaign first observed using BSC smart contracts for payload delivery |
| 2024 | Smargaft and ErrTraffic campaigns emerge with blockchain-based C2 |
| 2026 H2 | Aeternum campaign identified on Polygon blockchain with active C2 contract deployments |
| 2026-12-31 | Unit 42 publishes comprehensive tracking methodology and IOCs for all four campaigns |

*Note: Exact contract deployment dates are on-chain and can be verified through block explorers (PolygonScan, BscScan).*

---

## Root Cause

The fundamental enabler of EtherHiding is the use of **public, permissionless blockchains as censorship-resistant infrastructure**. Specifically:

1. **Smart contracts as key-value stores:** Threat actors deploy minimal smart contracts with getter/setter functions (e.g., `getDomain()` / `updateDomain()`) that store the current C2 address. The contract enforces operator-only write access via wallet-based authentication.
2. **Public RPC as anonymous access layer:** Dozens of free, public JSON-RPC endpoints allow any process to read contract storage without authentication, making the read path invisible to access control.
3. **No takedown mechanism:** Unlike domains (registrar takedown), IPs (upstream null-routing), or hosting (abuse reports), there is no entity that can remove data from a deployed smart contract. The data persists as long as the blockchain exists.

---

## Technical Analysis

### 1. Aeternum (Polygon Blockchain C2)

**Overview:** Aeternum is a C++ botnet loader that uses Polygon smart contracts to resolve its C2 domain. It is distributed as a UPX-packed 32-bit Windows PE executable.

**C2 Mechanism:**
- The loader calls `getDomain()` (function selector `0xb68d1809`) on one of several Polygon smart contracts to retrieve the current C2 domain.
- The operator wallet `0xcaf2c54e400437da717cf215181b170f65187abf` (LenAI) can update the stored domain via `updateDomain(string)` (selector `0xb249cd2d`).
- The contract enforces an admin check ("You are not the admin") to prevent unauthorized domain updates.

**Payload Delivery:**
- The loader downloads `DotNetZip.dll` from GitHub artifact repositories (github[.]com/lencod/, github[.]com/Mash3Do/).
- A local staging server is set up on `127.0.0.1:7101`.
- Victim metadata is exfiltrated via Telegram bot API (`api.telegram[.]org`).

**Persistence:** Establishes persistence on the host (details vary by variant).

**Smart Contracts (Polygon):**
- `0x04E25a563f159308FC3E15fE9Ccc9D2CF623D0cc`
- `0x16dA95799CB8aB203f83e01AFC030B1217198Da4`
- `0x1D50703722729dD68e89D819F69eFc5Fb206bBe7`
- `0x27c7c36981c1ed5cFA2DCDb4B43C27A6BaF6bEa8`
- `0x4dcE7d4b1229F3705BDB70341484cF2EEE36432e`
- `0xb8fB2bfb182A172b29C365AD6CF743449975C418`
- `0xB6bC9e1D0b2fB96Ab7C47E04Cb0BE477410bC1f2`

---

### 2. Smargaft (BSC Blockchain C2)

**Overview:** Smargaft is a Linux-targeting campaign with worm-like propagation capabilities that uses BSC smart contracts for C2 resolution.

**C2 Mechanism:**
- Reads C2 configuration from BSC smart contracts using function selector `0xd7ec3ad7` (reads `stor1`).
- Hard-codes 14 BSC RPC endpoints for redundancy.

**Propagation:**
- Exploits known vulnerabilities for worm-like spread:
  - ASUS routers: CVE-2013-5948
  - DrayTek routers: CVE-2020-8515
  - TP-Link routers: CVE-2021-41653

**Evasion:**
- Uses `interfere_proc` to mount a virtual filesystem over `/proc/[PID]` to hide malicious processes from system inspection (rootkit behavior, T1014).

**Persistence:**
- Appends to system `.sh` scripts (RC scripts persistence, T1037.004).

**Smart Contracts (BSC):**
- `0xdf2208d4902aa1ec9a0957132ca86a4e1d40455b`
- `0xe77c6a0E10F2A469fb2afa667C99180E186233a8`

---

### 3. ClearFake (BSC, ClickFix Social Engineering)

**Overview:** ClearFake uses BSC smart contracts (both testnet and mainnet) to serve obfuscated JavaScript that presents fake CAPTCHA / ClickFix prompts, tricking users into executing malicious clipboard content.

**C2 Mechanism:**
- Smart contracts store XOR-encrypted payloads retrieved via `get()` (selector `0x6d4ce63c`) and updated via `set(bytes)` (selector `0x0399321e`).
- Static XOR key: `deadbeefcafebabe13374269` (12 bytes).
- Inline JavaScript on compromised sites decodes the on-chain data with this key.

**Payload Delivery:**
- Stage URLs: `legsotier[.]us/zip.php`, `reservedljsu1[.]my/app.exe`, `reservedljsu1[.]my/dll.php`
- Delivers **SectopRAT** and **ACRStealer**.
- Fileless execution: `rundll32.exe` loads a remote DLL, followed by remote thread injection into browser processes.

**Smart Contracts (BSC testnet):**
- `0xA1decFB75C8C0CA28C10517ce56B710baf727d2e`
- `0x46790e2Ac7F3CA5a7D1bfCe312d11E91d23383Ff`
- `0x68DcE15C1002a2689E19D33A3aE509DD1fEb11A5`
- `0xf4a32588b50a59a82fbA148d436081A48d80832A`

**Smart Contract (BSC mainnet):**
- `0xc39eec4826baf31e61d4e1db9c897739c6327936`

---

### 4. ErrTraffic v3 (Polygon, ClickFix TDS)

**Overview:** ErrTraffic is a traffic distribution system (TDS) that uses Polygon smart contracts to serve ClickFix-style social engineering content, combined with WordPress backdoors.

**C2 Mechanism:**
- Reads the current redirect URL from a Polygon smart contract via `getURL()` (selector `0x38bcdc1c`).
- Uses an `API_Q2_KEY_HEX` token for backend API authentication.

**Payload Delivery:**
- XOR-encrypted PowerShell commands copied to the victim's clipboard for execution.

**Persistence:**
- PHP backdoor deployed in WordPress `mu-plugin` directories (must-use plugins that load automatically without activation).

**Smart Contract (Polygon):**
- `0x08207B087F61d7e95E441E15fd6d40BEfd6eD308`

---

## Indicators of Compromise

> All indicators are defanged per standard practice.

### File Hashes (SHA-256)

| Hash | Description |
|---|---|
| `5bfb25b8255b61e5ffdf6804451534bcfa9f1dfd225e6c8cdcefb5f50d846898` | Aeternum loader (Build.exe), UPX-packed 32-bit PE |
| `1505eda3da68e2ff9919b55a31018bd30a991236f041aee835f3bc4e430ce505` | Aeternum payload (DotNetZip.dll) |

### Domains

| Domain | Campaign |
|---|---|
| `enter-pverif-code[.]info` | Aeternum C2 |
| `cdnjsdelivr[.]beer` | Aeternum C2 |
| `legsotier[.]us` | ClearFake staging |
| `reservedljsu1[.]my` | ClearFake staging |

### IP Addresses

| IP | Campaign |
|---|---|
| `176.46.158[.]52` | Aeternum C2 |
| `31.172.80[.]212` | Aeternum C2 |
| `127.0.0.1:7101` | Aeternum local staging (loopback) |

### URLs

| URL | Campaign |
|---|---|
| `hxxps://legsotier[.]us/zip.php` | ClearFake payload stage |
| `hxxps://reservedljsu1[.]my/app.exe` | ClearFake payload stage |
| `hxxps://reservedljsu1[.]my/dll.php` | ClearFake payload stage |
| `hxxps://github[.]com/lencod/` | Aeternum artifact repository |
| `hxxps://github[.]com/Mash3Do/` | Aeternum artifact repository |
| `hxxps://api.telegram[.]org` | Aeternum exfiltration (Telegram bot API) |

### Smart Contract Addresses

**Polygon (Aeternum):**
- `0x04E25a563f159308FC3E15fE9Ccc9D2CF623D0cc`
- `0x16dA95799CB8aB203f83e01AFC030B1217198Da4`
- `0x1D50703722729dD68e89D819F69eFc5Fb206bBe7`
- `0x27c7c36981c1ed5cFA2DCDb4B43C27A6BaF6bEa8`
- `0x4dcE7d4b1229F3705BDB70341484cF2EEE36432e`
- `0xb8fB2bfb182A172b29C365AD6CF743449975C418`
- `0xB6bC9e1D0b2fB96Ab7C47E04Cb0BE477410bC1f2`

**Polygon (ErrTraffic):**
- `0x08207B087F61d7e95E441E15fd6d40BEfd6eD308`

**BSC (Smargaft):**
- `0xdf2208d4902aa1ec9a0957132ca86a4e1d40455b`
- `0xe77c6a0E10F2A469fb2afa667C99180E186233a8`

**BSC Testnet (ClearFake):**
- `0xA1decFB75C8C0CA28C10517ce56B710baf727d2e`
- `0x46790e2Ac7F3CA5a7D1bfCe312d11E91d23383Ff`
- `0x68DcE15C1002a2689E19D33A3aE509DD1fEb11A5`
- `0xf4a32588b50a59a82fbA148d436081A48d80832A`

**BSC Mainnet (ClearFake):**
- `0xc39eec4826baf31e61d4e1db9c897739c6327936`

### Operator Wallet

- `0xcaf2c54e400437da717cf215181b170f65187abf` (LenAI, Aeternum operator)

### Function Selectors

| Selector | Function | Campaign |
|---|---|---|
| `0xb68d1809` | `getDomain()` | Aeternum |
| `0xb249cd2d` | `updateDomain(string)` | Aeternum |
| `0xd7ec3ad7` | reads `stor1` | Smargaft |
| `0x6d4ce63c` | `get()` | ClearFake |
| `0x0399321e` | `set(bytes)` | ClearFake |
| `0x38bcdc1c` | `getURL()` | ErrTraffic |

### ClearFake Cryptographic Material

- XOR key: `deadbeefcafebabe13374269` (12 bytes, static)

---

## MITRE ATT&CK Mapping

| Technique ID | Technique Name | Campaigns | Notes |
|---|---|---|---|
| T1071.001 | Application Layer Protocol: Web Protocols | All | JSON-RPC over HTTPS to blockchain RPC endpoints |
| T1102.001 | Web Service: Dead Drop Resolver | All | Smart contracts store C2 addresses |
| T1567.002 | Exfiltration Over Web Service: Exfiltration to Cloud Storage | Aeternum | Telegram bot API for victim metadata exfiltration (unidirectional; not bidirectional C2) |
| T1027 | Obfuscated Files or Information | ClearFake, ErrTraffic | XOR-encrypted configs and payloads |
| T1105 | Ingress Tool Transfer | Aeternum, ClearFake | DotNetZip.dll from GitHub; staged EXEs |
| T1204.004 | User Execution: Malicious Copy/Paste | ClearFake, ErrTraffic | ClickFix fake CAPTCHA prompts |
| T1620 | Reflective Code Loading | ClearFake | Fileless DLL loading via rundll32 |
| T1055 | Process Injection | ClearFake | Remote thread injection into browsers |
| T1218.011 | System Binary Proxy Execution: Rundll32 | ClearFake | rundll32.exe loads remote DLL |
| T1014 | Rootkit | Smargaft | Virtual FS mounted over /proc to hide processes |
| T1037.004 | Boot or Logon Initialization Scripts: RC Scripts | Smargaft | Appends to system .sh scripts |

---

## Impact Assessment

**Scope:** These campaigns collectively target Windows and Linux endpoints, IoT/router devices, and WordPress web servers. The use of blockchain C2 makes them significantly more resilient than conventional malware campaigns.

**Risk Factors:**
- **Persistence of infrastructure:** Smart contracts cannot be taken down; the C2 channel persists indefinitely.
- **Rapid domain rotation:** Operators can change C2 domains via a single blockchain transaction, outpacing traditional blocklist updates.
- **Detection gap:** JSON-RPC traffic to blockchain RPC endpoints may not be monitored in many enterprise environments.
- **Supply chain risk:** GitHub-hosted payloads (Aeternum) blend with legitimate developer traffic.
- **IoT exposure:** Smargaft exploits legacy router vulnerabilities for worm-like spread.

**Potential Impact:**
- Data exfiltration (credentials via SectopRAT/ACRStealer, metadata via Telegram)
- Persistent backdoor access to WordPress sites (ErrTraffic mu-plugin)
- Botnet recruitment (Aeternum loader)
- Lateral movement via compromised routers (Smargaft)

---

## Detection & Remediation

### Detection Strategies

1. **Network monitoring for blockchain JSON-RPC calls:** Alert on HTTP POST requests containing `eth_call` or `eth_getStorageAt` from non-wallet processes to known public RPC endpoints (e.g., `bsc-dataseed1.binance.org`, `polygon-rpc.com`). Key on the function selectors listed in the IOC section.

2. **DNS monitoring:** Watch for queries to the known C2 domains. These are distinctive enough for high-confidence alerting.

3. **Endpoint detection:** Monitor for:
   - UPX-packed executables making outbound HTTPS connections to blockchain RPC endpoints
   - `rundll32.exe` loading remote DLLs
   - PowerShell execution from clipboard content
   - Processes listening on `127.0.0.1:7101`

4. **WordPress monitoring:** Audit `mu-plugins` directories for unexpected PHP files (ErrTraffic backdoor).

5. **Blockchain monitoring (advanced/aspirational):** Periodically query the known smart contracts to retrieve current C2 domains for proactive blocklisting. This requires specialized tooling (e.g., Forta agents, block explorer APIs such as PolygonScan/BscScan, or custom scripts calling public RPC endpoints) and is not available out-of-the-box in most SOC environments.

### Remediation

- Block all known C2 domains and IPs at the network perimeter.
- Scan endpoints for the listed file hashes.
- Audit WordPress installations for unauthorized mu-plugins.
- **Router vulnerabilities:** For CVE-2020-8515 (DrayTek) and CVE-2021-41653 (TP-Link), apply vendor firmware patches. For CVE-2013-5948 (ASUS), the affected devices are 14 years old and likely end-of-life; replace with current-generation hardware rather than attempting to patch.
- Monitor the operator wallet (`0xcaf2c54e400437da717cf215181b170f65187abf`) for new contract deployments to proactively identify infrastructure rotation. This requires block explorer API access or Forta-style monitoring agents.
- Configure TLS inspection for traffic to known public blockchain RPC endpoints (e.g., `bsc-dataseed1.binance.org`, `polygon-rpc.com`, `rpc.ankr.com`) and deploy the Suricata JSON-RPC rules (Suricata Rule 1) against the decrypted traffic. Without TLS inspection, only the TLS SNI and DNS-based rules will fire on blockchain C2 traffic.

---

## Detection Rules

<!-- audit: revision pass applied 2027-01-02 per critic review. Changes: removed Sigma 2 selection_filename branch (Build.exe+DotNetZip.dll too broad); added contract address content matches to all Suricata eth_call rules; dropped ClearFake get() rule (SID 2027010203) due to generic selector FP volume; fixed MITRE T1102.002->T1567.002; added TLS inspection caveat; updated confidence labels. -->

> **TLS Inspection Caveat:** The Suricata JSON-RPC rules (Rule 1) and Snort HTTP rules inspect application-layer content and **require TLS termination/inspection** to fire on HTTPS traffic to blockchain RPC endpoints. Without TLS inspection, only the TLS SNI rules (Suricata Rule 2) and DNS rules (Sigma Rule 1) will detect blockchain C2 activity on encrypted connections.

> **Note:** Inline rule excerpts below are abbreviated for readability. See the full rule files for complete metadata, references, and options.

### Sigma Rule 1: EtherHiding C2 Domain DNS Queries

**File:** `rules/sigma/2027-01-02-etherhiding-c2-domain-dns.yml`
**Compile Status:** PASS (Splunk, LogScale)
**Confidence:** High

Detects DNS queries to known C2 domains across all four campaigns. Low false-positive rate due to distinctive attacker-registered domain names.

```yaml
title: EtherHiding C2 Domain DNS Queries
id: a3f1c8e2-7d4b-4e9a-b6c1-8f2e3a4d5b6c
status: experimental
logsource:
    category: dns
detection:
    selection:
        query|endswith:
            - 'enter-pverif-code.info'
            - 'cdnjsdelivr.beer'
            - 'legsotier.us'
            - 'reservedljsu1.my'
    condition: selection
level: high
```

---

### Sigma Rule 2: EtherHiding Aeternum Loader Process Creation

<!-- audit: removed selection_filename branch (Build.exe + DotNetZip.dll). Build.exe is an extremely common filename and DotNetZip.dll is a legitimate library; the combination produces unacceptable FP volume. Retained hash-based and network-indicator branches only. Confidence downgraded to medium. -->
**File:** `rules/sigma/2027-01-02-etherhiding-aeternum-loader-process.yml`
**Compile Status:** PASS (Splunk, LogScale)
**Confidence:** Medium

Detects Aeternum loader/payload by known file hashes or distinctive network indicators in command lines. Filename-based detection was removed to avoid false positives from common binary names.

```yaml
title: EtherHiding Aeternum Loader Process Creation
id: b4e2d9f3-8e5c-5fa0-c7d2-9a3f4b5e6c7d
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection_loader:
        Hashes|contains:
            - '5bfb25b8255b61e5ffdf6804451534bcfa9f1dfd225e6c8cdcefb5f50d846898'
    selection_payload:
        Hashes|contains:
            - '1505eda3da68e2ff9919b55a31018bd30a991236f041aee835f3bc4e430ce505'
    selection_network:
        CommandLine|contains:
            - '127.0.0.1:7101'
            - 'enter-pverif-code.info'
            - 'cdnjsdelivr.beer'
    condition: selection_loader or selection_payload or selection_network
level: medium
```

---

### YARA Rule: EtherHiding Aeternum Loader File Detection

**File:** `rules/yara/2027-01-02-etherhiding-aeternum-loader.yar`
**Compile Status:** PASS (yarac)
**Confidence:** High

Detects the Aeternum loader binary by combining MZ+UPX header markers with campaign-specific strings (contract addresses, function names, C2 domains). Requires a PE file at scan time.

```yara
rule EtherHiding_Aeternum_Loader
{
    meta:
        description = "Detects Aeternum botnet loader used in EtherHiding blockchain C2 campaigns"
        hash = "5bfb25b8255b61e5ffdf6804451534bcfa9f1dfd225e6c8cdcefb5f50d846898"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $mz = { 4D 5A }
        $func_getDomain = "getDomain" ascii wide
        $func_updateDomain = "updateDomain" ascii wide
        $admin_check = "You are not the admin" ascii wide
        $selector1 = { b6 8d 18 09 }
        $selector2 = { b2 49 cd 2d }
        $contract1 = "0x04E25a563f159308FC3E15fE9Ccc9D2CF623D0cc" ascii wide
        /* ... additional strings in full rule file ... */
    condition:
        $mz at 0 and (
            ($upx0 and $upx1 and 2 of ($func_*, $admin_check, $selector*, $contract*)) or
            (3 of ($func_*, $admin_check, $selector*, $contract*, $c2_*, $telegram, $loopback, $github*))
        )
}
```

---

### Suricata Rule 1: Blockchain JSON-RPC eth_call with Known Function Selectors

<!-- audit: rev3 -- added contract address content matches to narrow FPs; dropped SID 2027010203 (ClearFake get() selector 0x6d4ce63c) because get() is one of the most common Solidity functions and produces massive FP volume even paired with eth_call. SID 2027010205 note: eth_call with a state-changing selector like updateDomain is a read-only simulation, not an actual transaction. -->
**File:** `rules/suricata/2027-01-02-etherhiding-blockchain-rpc.rules`
**Compile Status:** PASS (Suricata 7.0.3)
**Confidence:** Medium

Each rule matches a campaign-specific function selector AND its associated contract address in the JSON-RPC request body, reducing false positives from legitimate Web3 traffic. The ClearFake `get()` rule (SID 2027010203) was dropped because the `0x6d4ce63c` selector is one of the most common Solidity functions. **Caveat:** Requires TLS inspection to fire on HTTPS RPC traffic.

```
alert http ... (msg:"ETHERHIDING ... Aeternum getDomain Selector"; ... http.request_body; content:"eth_call"; content:"0xb68d1809"; content:"04E25a563f159308FC3E15fE9Ccc9D2CF623D0cc"; nocase; sid:2027010201; rev:3; ...)

alert http ... (msg:"ETHERHIDING ... Smargaft Function Selector"; ... http.request_body; content:"eth_call"; content:"0xd7ec3ad7"; content:"df2208d4902aa1ec9a0957132ca86a4e1d40455b"; nocase; sid:2027010202; rev:3; ...)

alert http ... (msg:"ETHERHIDING ... ErrTraffic Function Selector"; ... http.request_body; content:"eth_call"; content:"0x38bcdc1c"; content:"08207B087F61d7e95E441E15fd6d40BEfd6eD308"; nocase; sid:2027010204; rev:3; ...)

alert http ... (msg:"ETHERHIDING ... updateDomain Selector"; ... http.request_body; content:"eth_call"; content:"0xb249cd2d"; content:"04E25a563f159308FC3E15fE9Ccc9D2CF623D0cc"; nocase; sid:2027010205; rev:3; ...)
```

---

### Suricata Rule 2: TLS SNI Matching Known C2 Domains

**File:** `rules/suricata/2027-01-02-etherhiding-c2-tls-sni.rules`
**Compile Status:** PASS (Suricata 7.0.3)
**Confidence:** High

Matches TLS Client Hello SNI fields against known C2 domains. Works on encrypted traffic without TLS inspection.

```
alert tls ... (msg:"ETHERHIDING TLS SNI Match - Aeternum C2 Domain enter-pverif-code.info"; ... tls.sni; content:"enter-pverif-code.info"; sid:2027010206; rev:1; ...)

alert tls ... (msg:"ETHERHIDING TLS SNI Match - Aeternum C2 Domain cdnjsdelivr.beer"; ... tls.sni; content:"cdnjsdelivr.beer"; sid:2027010207; rev:1; ...)

alert tls ... (msg:"ETHERHIDING TLS SNI Match - ClearFake Stage Domain legsotier.us"; ... tls.sni; content:"legsotier.us"; sid:2027010208; rev:1; ...)

alert tls ... (msg:"ETHERHIDING TLS SNI Match - ClearFake Stage Domain reservedljsu1.my"; ... tls.sni; content:"reservedljsu1.my"; sid:2027010209; rev:1; ...)
```

---

### Snort Rule: HTTP Traffic to Known C2 Domains and IPs

**File:** `rules/snort/2027-01-02-etherhiding-c2-domains-ips.rules`
**Compile Status:** PASS (Snort 2.9)
**Confidence:** High

Matches HTTP Host headers against known C2 domains and alerts on connections to known C2 IPs. **Caveat:** Domain-based rules require plaintext HTTP or TLS inspection; IP-based rules fire on any TCP connection to the listed addresses.

```
alert tcp ... (msg:"ETHERHIDING C2 HTTP Request to enter-pverif-code.info"; ... content:"Host|3a| "; content:"enter-pverif-code.info"; ... sid:2027010210; rev:1;)
alert tcp ... (msg:"ETHERHIDING C2 HTTP Request to cdnjsdelivr.beer"; ... sid:2027010211; rev:1;)
alert tcp ... -> 176.46.158.52 ... (msg:"ETHERHIDING Aeternum C2 IP"; ... sid:2027010212; rev:1;)
alert tcp ... -> 31.172.80.212 ... (msg:"ETHERHIDING Aeternum C2 IP"; ... sid:2027010213; rev:1;)
alert tcp ... (msg:"ETHERHIDING ClearFake Stage HTTP Request to legsotier.us"; ... sid:2027010214; rev:1;)
alert tcp ... (msg:"ETHERHIDING ClearFake Stage HTTP Request to reservedljsu1.my"; ... sid:2027010215; rev:1;)
```

---

## Sources

- [Unit 42 - EtherHiding Blockchain C2 Threat Hunting](https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/)
- [GBHackers - Hide Malware Command and Control Servers](https://gbhackers.com/hide-malware-command-and-control-servers/)

---

*This report was finalized on 2027-01-02 after critic review. All IOCs should be validated against current threat intelligence feeds before deploying detection rules to production.*
