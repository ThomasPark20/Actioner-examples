# Technical Analysis Report: HaloPSA "Halo2Shell" Unauthenticated RCE (2026-12-28)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-28
Version: 1.0

## Executive Summary

On December 27, 2026 at approximately 20:35 UTC, security researcher Sean Bales publicly released "Halo2Shell," a fully-weaponized exploit chain with working proof-of-concept code targeting HaloPSA, a professional services automation platform widely used by managed service providers (MSPs). The chain achieves unauthenticated remote code execution as `NT AUTHORITY\SYSTEM` on HaloPSA servers by chaining an anonymous API endpoint bypass, SQL injection, API key minting, and code execution through the bundled `wkhtmltoimage.exe` renderer. No CVE has been assigned. Halo responded by taking its entire hosted platform offline across all regions and deploying emergency patches. Huntress identified approximately 56 self-hosted HaloPSA instances and reported no exploitation observed in the wild at the time of publication. Because HaloPSA stores MSP credentials, RMM integrations, and client documentation, a compromised instance could serve as a pivot point to downstream MSP clients.

## Background: HaloPSA

HaloPSA is a cloud-hosted and self-hosted professional services automation (PSA) platform used by MSPs to manage ticketing, billing, asset management, and IT service delivery. It integrates with RMM tools, Microsoft 365, and other platforms, often storing privileged credentials and network documentation. The platform runs on IIS with a .NET backend and SQL Server database. Its significance as a target lies in the MSP supply chain: compromising a single HaloPSA instance can provide access to the credentials and remote management capabilities for all of that MSP's downstream clients.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-27 ~20:35 | Sean Bales publishes Halo2Shell exploit chain with PoC on GitHub |
| 2026-12-27 21:04-21:10 | Halo applies initial firewall rules; ticket access briefly disrupted, Slack ticket creation suspended |
| 2026-12-27 21:39 | Halo publicly discloses the API ticket-creation vulnerability |
| 2026-12-27 22:06 | First fix built, tested, and rolling out to hosted instances |
| 2026-12-27 22:19 | Second vulnerable endpoint (`/api/kbarticle/vote`) discovered |
| 2026-12-27 22:37 | All hosted instances taken offline; Halo reports "no evidence of breach" in firewall logs |
| 2026-12-27 22:56 | Researcher publishes additional findings |
| 2026-12-28 00:03 | Fix for original flaw validated; instances remain offline |
| 2026-12-28 00:43 | Halo confirms additional vulnerabilities are valid |
| 2026-12-28 01:34 | Patches built for all additional critical flaws |
| 2026-12-28 02:32 | Beta release with fixes targeted for 04:00 UTC |

## Root Cause: Anonymous API Endpoint with Unsafe SQL Lookup

The root cause is an unauthenticated API endpoint at `/api/Tickets` that accepts a POST request with the `_importtype` parameter set to `slack`. This bypasses the authentication gate entirely, allowing anonymous callers to reach an unsafe `sqllookup` parameter that executes arbitrary SQL queries against the HaloPSA database using the IIS application pool's database credentials. A second potential entry point exists at `/api/kbarticle/vote` using `extra_actions` or `sqllookup` parameters (confirmation status noted by Huntress). The combination of anonymous access and unrestricted SQL execution provides the foundation for the full exploit chain.

## Technical Analysis of the Malicious Payload

### 1. Anonymous Authentication Bypass (Initial Access)

An unauthenticated HTTP POST to `/api/Tickets` with the body parameter `_importtype` set to `slack` bypasses the HaloPSA authentication gate. The exploit sends a crafted `sqllookup` parameter that is passed directly to SQL Server for execution. This gives the attacker read/write access to the entire HaloPSA database under the IIS app pool's database login identity.

A second entry point may exist at `/api/kbarticle/vote` using `extra_actions` or `sqllookup` parameters.

### 2. API Key Minting and Privilege Escalation (Database)

Using the SQL injection, the attacker:
- Creates an administrator-level API application in the HaloPSA database with the naming convention `HALOPSA-OP-*` and description "HALOPSA operator temporary API key"
- Optionally resets an administrator user's password for direct UI access
- The minted API key provides full administrative access to all HaloPSA API endpoints

### 3. Code Execution via Email Template Preview

With administrator API access, the attacker:
1. Stages a PowerShell script (filename pattern `r-*.ps1`) through HaloPSA's email attachment storage at `...\Attachments\SentItems\<id>\`
2. Sends a POST to `/api/EmailTemplate/preview` with a crafted HTML payload
3. HaloPSA renders the template using its bundled `wkhtmltoimage.exe`
4. The HTML payload triggers `cmd.exe` which executes the staged PowerShell script

### 4. Privilege Escalation to SYSTEM

The exploit abuses `SeImpersonatePrivilege` held by the IIS application pool identity to escalate from the web worker process to `NT AUTHORITY\SYSTEM`. It deploys a reverse shell helper binary (filename pattern `h-*.exe`) that:
1. Connects outbound on TCP port 4444 (default) to the attacker
2. Launches `powershell.exe -WindowStyle Hidden -EncodedCommand ...` as SYSTEM

The full process tree on a compromised server:

```
w3wp.exe
  └─ wkhtmltoimage.exe
       └─ cmd.exe
            └─ powershell.exe -File ...\Attachments\SentItems\<id>\r-*.ps1
                 └─ h-*.exe --reverse <host> <port>
                      └─ powershell.exe -WindowStyle Hidden -EncodedCommand ... (SYSTEM)
```

### 5. Anti-Forensics / Cleanup

The exploit chain includes a cleanup stage that deletes staged files (the PowerShell script and reverse shell binary) from the Attachments directory after execution. Huntress notes that the password reset step is optional and some stages produce no process-level telemetry, meaning endpoint detection alone may miss earlier stages of the chain. Only IIS logs and the HaloPSA API application list can definitively rule out exploitation.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

**Note:** All indicators below are derived from static analysis of the published PoC code. No exploitation has been observed in the wild. All values (user-agent, filenames, ports) are trivially modifiable by an attacker.

### Package / Software Level

| Package / Component | Malicious Version | Description |
|---------------------|-------------------|-------------|
| HaloPSA | 2.250.112 (confirmed vulnerable) | Self-hosted and hosted PSA platform; fixed version not publicly named |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Windows | `...\Attachments\SentItems\<id>\r-*.ps1` | N/A (dynamic) | Staged PowerShell script for initial execution |
| Windows | `...\Attachments\SentItems\<id>\h-*.exe` | N/A (dynamic) | Reverse shell helper binary |

### Network

| Type | Value | Context |
|------|-------|---------|
| Default Port | TCP 4444 outbound | Default reverse shell port in PoC |
| User-Agent | `Halo2Shell/1.0` | Default PoC user-agent string (IIS logs) |
| URL Path | `/api/Tickets` (POST) | Initial exploit entry point |
| URL Path | `/api/kbarticle/vote` (POST) | Possible alternate entry point |
| URL Path | `/api/EmailTemplate/preview` (POST) | Code execution trigger endpoint |

### Behavioral

| Indicator | Description |
|-----------|-------------|
| `w3wp.exe` > `wkhtmltoimage.exe` > `cmd.exe` > `powershell.exe` | Full exploit process chain on HaloPSA server |
| API application named `HALOPSA-OP-*` | Attacker-created admin API key with description "HALOPSA operator temporary API key" |
| Anonymous POST to `/api/Tickets` with `_importtype=slack` and `sqllookup` parameter | Authentication bypass with SQL injection |
| Unexpected administrator password resets | Optional exploit chain step |
| PowerShell with `-File` flag referencing `Attachments\SentItems` path | Staged payload execution |
| `powershell.exe -WindowStyle Hidden -EncodedCommand` running as SYSTEM | Post-escalation command execution |

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Unauthenticated POST to `/api/Tickets` with `_importtype=slack` bypasses auth gate |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Staged `.ps1` script executed via `-File` flag; encoded commands via `-EncodedCommand` |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | `cmd.exe` spawned by `wkhtmltoimage.exe` to execute staged payload |
| T1203 | Exploitation for Client Execution | HaloPSA's `wkhtmltoimage.exe` abused to trigger code execution from HTML template |
| T1134.001 | Access Token Manipulation: Token Impersonation/Theft | `SeImpersonatePrivilege` abused to escalate from IIS app pool to SYSTEM |
| T1098 | Account Manipulation | Administrator-level API application created in HaloPSA database via SQL injection |
| T1078.003 | Valid Accounts: Local Accounts | Optional administrator password reset for direct access |
| T1070.004 | Indicator Removal: File Deletion | Staged exploit files deleted after execution |

## Impact Assessment

**Breadth:** All self-hosted and hosted HaloPSA instances running version 2.250.112 (and potentially other versions) are affected. Hosted instances span UK, EU, Canada, US, Asia-Pacific, and South Africa regions. Huntress identified approximately 56 self-hosted instances through its agent telemetry; the total number of exposed self-hosted instances is likely higher. Each compromised HaloPSA server potentially exposes every MSP client whose credentials or integrations are stored in the platform.

**Depth:** The exploit achieves the maximum possible impact -- unauthenticated SYSTEM-level code execution. Combined with access to stored MSP credentials and RMM integrations, an attacker could pivot to downstream client environments. Services affected during the hosted platform outage include: core application, email processing, integration syncs, reporting, automations, live chat, and trial instances.

**Stealth:** The exploit includes cleanup of staged files and some stages produce no process telemetry. The optional password reset and some chain stages leave gaps in endpoint detection. IIS logs and database audit logs are the most reliable evidence sources.

## Detection & Remediation

### Immediate Detection

**IIS Log Review (run on HaloPSA servers):**
```powershell
# Search for Halo2Shell user-agent
Select-String -Path "C:\inetpub\logs\LogFiles\W3SVC*\*.log" -Pattern "Halo2Shell"

# Search for anonymous POST to /api/Tickets
Select-String -Path "C:\inetpub\logs\LogFiles\W3SVC*\*.log" -Pattern "POST.*/api/Tickets"

# Search for POST to EmailTemplate preview
Select-String -Path "C:\inetpub\logs\LogFiles\W3SVC*\*.log" -Pattern "POST.*/api/EmailTemplate/preview"
```

**HaloPSA Application Review:**
- Check for unauthorized API applications, especially those matching the pattern `HALOPSA-OP-*`
- Review administrator accounts for unexpected password changes
- Inspect the `Attachments\SentItems` directory for unusual `.ps1` or `.exe` files

**Process Hunting (Sysmon/EDR):**
```
# Look for wkhtmltoimage spawning command interpreters
ParentImage ends with \wkhtmltoimage.exe AND Image ends with \cmd.exe OR \powershell.exe
```

### Remediation

1. **Immediate: Take HaloPSA offline.** This includes production, test, UAT, and any server running HaloPSA regardless of naming convention. Block both internet and internal network access.
2. **Preserve evidence:** Snapshot the server and copy IIS logs, application logs, and database logs before any changes.
3. **If no compromise found:** Install the vendor-provided fixed version from the Halo support portal, run the upgrader, restart the IIS site, and verify the build under Help > About.
4. **If compromise confirmed:** Isolate the server, engage incident response, and rebuild the Windows host. Rotate ALL credentials stored in HaloPSA -- including Microsoft 365 tokens, RMM integration keys, and any passwords stored in tickets or documentation. Review downstream platforms for unauthorized activity.
5. **Post-patch:** Note that upgrading does not remove access gained earlier. Unauthorized API applications, compromised credentials, malicious files, or Windows persistence mechanisms survive patching. Explicitly audit and remove any attacker-created artifacts.
6. **Interim WAF mitigation (if taking offline is not immediately possible):** Apply Halo's published WAF rules blocking POST requests to `/api/tickets` and `/api/kbarticle/vote` carrying `_importtype` of `"slack"`, `extra_actions`, or `sqllookup`, plus oversized request bodies.

### Long-Term Hardening

- Disable anonymous access to all HaloPSA API endpoints (Halo has indicated they plan to disable anonymous/unauthenticated functions on restoration)
- Implement network segmentation to restrict HaloPSA server access to necessary clients only
- Deploy WAF rules on all internet-facing HaloPSA instances
- Enable Sysmon on HaloPSA servers to capture process creation chains and network connections
- Monitor for the creation of new API applications in HaloPSA as a standing alert
- For MSP clients: verify unusual requests out of band and review Microsoft 365 sign-ins, admin accounts, and app consents tied to the MSP

## Detection Rules

Five Sigma rules cover the endpoint process chain, web log indicators, and staged payload execution. Three Suricata rules and three Snort rules cover the network exploit signatures. The PoC-specific user-agent string is a strong but trivially evadable indicator; the process chain rules (wkhtmltoimage spawning cmd/powershell) are the highest-value behavioral detections for this exploit. All network rules require deployment on segments that can inspect traffic to HaloPSA servers.

**Portability note:** Sigma Rules 3 and 5 use the `webserver` log source category and require a SIEM that ingests IIS or other web server access logs. These rules do not apply to EDR-only platforms such as CrowdStrike Falcon, which lack web server log telemetry.

### Sigma Rule 1: wkhtmltoimage Spawning Command Interpreter

Detects wkhtmltoimage.exe spawning cmd.exe or powershell.exe, the core execution mechanism of the Halo2Shell chain.

**Compile: ✅ compiles (sigma convert splunk + log_scale exit 0) | Confidence: medium**
<!-- audit: compiled via sigma convert --without-pipeline -t splunk and -t log_scale on 2026-12-28, exit 0 both. Behavioral rule keyed on parent-child relationship; medium confidence because wkhtmltoimage rarely spawns shells in legitimate use but it is not impossible in custom template scenarios. sigma check blocked by MITRE ATT&CK data fetch (proxy 403), does not affect syntax validity. -->

```yaml
title: HaloPSA Halo2Shell - wkhtmltoimage Spawning Command Interpreter
id: 0403b84e-eaff-49df-b11c-a488ebe178a3
status: experimental
description: >
    Detects wkhtmltoimage.exe spawning cmd.exe or powershell.exe, consistent with
    the Halo2Shell exploit chain that abuses HaloPSA email template preview rendering
    for code execution.
references:
    - https://www.huntress.com/blog/halo2shell-halopsa
author: Actioner
date: 2026-12-28
tags:
    - attack.t1203
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith: '\wkhtmltoimage.exe'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
    condition: selection_parent and selection_child
falsepositives:
    - Legitimate HaloPSA email template rendering that invokes system commands (unlikely in production)
level: high
```

### Sigma Rule 2: Full Exploit Process Chain with SentItems Path

Detects the specific Halo2Shell chain where wkhtmltoimage spawns cmd.exe referencing the Attachments\SentItems staging directory.

**Compile: ✅ compiles (sigma convert splunk + log_scale exit 0) | Confidence: medium**
<!-- audit: compiled via sigma convert --without-pipeline -t splunk and -t log_scale on 2026-12-28, exit 0 both. More specific than Rule 1 with SentItems path match; medium confidence as behavioral rule with PoC-specific path that could be changed by a modified exploit. -->

```yaml
title: HaloPSA Halo2Shell - Full Exploit Process Chain
id: f822f1a8-cbb1-42b3-9e02-1742671562c5
status: experimental
description: >
    Detects the full Halo2Shell process ancestry chain where w3wp.exe spawns
    wkhtmltoimage.exe which then spawns cmd.exe, indicating exploitation of
    HaloPSA email template preview for code execution.
references:
    - https://www.huntress.com/blog/halo2shell-halopsa
author: Actioner
date: 2026-12-28
tags:
    - attack.t1203
    - attack.t1059.003
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith: '\wkhtmltoimage.exe'
        Image|endswith: '\cmd.exe'
        CommandLine|contains: 'Attachments\SentItems'
    condition: selection
falsepositives:
    - None expected in production environments
level: critical
```

### Sigma Rule 3: Halo2Shell Default User-Agent in Web Logs

Detects the default Halo2Shell PoC user-agent string in web server access logs. Trivially changed by an attacker but catches default PoC usage and scanner activity.

**Compile: ✅ compiles (sigma convert splunk + log_scale exit 0) | Confidence: high**
<!-- audit: compiled via sigma convert --without-pipeline -t splunk and -t log_scale on 2026-12-28, exit 0 both. Static PoC-specific string match; high confidence for identifying default PoC usage. Easily evaded by changing the user-agent. -->

```yaml
title: HaloPSA Halo2Shell - Default Exploit User-Agent in Web Logs
id: 3c607d0b-a6d2-42d0-a4bf-9d0cd99b8495
status: experimental
description: >
    Detects the default Halo2Shell PoC user agent string in web server logs.
    Attackers may change this value, but default PoC usage is a strong indicator.
references:
    - https://www.huntress.com/blog/halo2shell-halopsa
author: Actioner
date: 2026-12-28
tags:
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-useragent|contains: 'Halo2Shell'
    condition: selection
falsepositives:
    - Security researchers scanning with default PoC settings
level: critical
```

### Sigma Rule 4: PowerShell Execution from Attachments SentItems

Detects PowerShell executing a script from the HaloPSA Attachments\SentItems staging directory, the PoC's payload delivery location.

**Compile: ✅ compiles (sigma convert splunk + log_scale exit 0) | Confidence: medium**
<!-- audit: compiled via sigma convert --without-pipeline -t splunk and -t log_scale on 2026-12-28, exit 0 both. PoC-specific directory path in command line; medium confidence as path is unique to this exploit chain but modifiable by attacker. -->

```yaml
title: HaloPSA Halo2Shell - PowerShell Execution from Attachments SentItems
id: 326d5b6f-40a5-443d-8a8b-b5ebd02f8b0d
status: experimental
description: >
    Detects PowerShell executing a script from the HaloPSA Attachments\SentItems
    directory, which is the staging location used by the Halo2Shell exploit chain.
references:
    - https://www.huntress.com/blog/halo2shell-halopsa
author: Actioner
date: 2026-12-28
tags:
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_process:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
    selection_cmdline:
        CommandLine|contains|all:
            - '-File'
            - 'Attachments\SentItems'
            - '.ps1'
    condition: selection_process and selection_cmdline
falsepositives:
    - None expected in standard HaloPSA operations
level: critical
```

### Sigma Rule 5: POST to EmailTemplate Preview Endpoint

Detects HTTP POST requests to the HaloPSA `/api/EmailTemplate/preview` endpoint in web server logs, which triggers code execution in the Halo2Shell chain. This rule will fire on legitimate administrator use of the email template preview feature; it is best deployed as a correlation indicator alongside other Halo2Shell rules rather than as a standalone high-priority alert.

**Compile: ✅ compiles (sigma convert splunk + log_scale exit 0) | Confidence: medium**
<!-- audit: compiled via sigma convert --without-pipeline -t splunk and -t log_scale on 2026-12-28, exit 0 both. Web log detection; medium confidence because legitimate admin use of email template preview exists but is infrequent and would be auditable. -->

```yaml
title: HaloPSA Halo2Shell - POST to EmailTemplate Preview Endpoint
id: 0b09168d-dc00-40fb-953f-b4f0f120fe5b
status: experimental
description: >
    Detects HTTP POST requests to the HaloPSA /api/EmailTemplate/preview endpoint,
    which triggers code execution via wkhtmltoimage rendering in the Halo2Shell chain.
references:
    - https://www.huntress.com/blog/halo2shell-halopsa
author: Actioner
date: 2026-12-28
tags:
    - attack.t1190
logsource:
    category: webserver
detection:
    selection_method:
        cs-method: 'POST'
    selection_uri:
        cs-uri-stem|contains: '/api/EmailTemplate/preview'
    condition: selection_method and selection_uri
falsepositives:
    - Legitimate HaloPSA administrator use of email template preview functionality
level: high
```

### Suricata Rule 1: Halo2Shell Default User-Agent

Detects the default Halo2Shell PoC user-agent in HTTP traffic to HaloPSA servers. Caveat: trivially evaded by changing the user-agent string.

**Compile: ⚠️ uncompiled (structural check only -- suricata not installed) | Confidence: high**
<!-- audit: structural check passed: dot-notation buffers (http.user_agent), required fields (msg, sid, rev), flow keyword present, protocol matches buffers. suricata binary not available for -T validation. -->

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - HaloPSA Halo2Shell Default User-Agent"; flow:established,to_server; http.user_agent; content:"Halo2Shell"; fast_pattern; classtype:web-application-attack; reference:url,www.huntress.com/blog/halo2shell-halopsa; metadata:author Actioner, created_at 2026-12-28; sid:2100201; rev:1;)
```

### Suricata Rule 2: POST to /api/Tickets with sqllookup

Detects HTTP POST to the `/api/Tickets` endpoint with `sqllookup` in the request body, the initial exploitation step of the Halo2Shell chain.

**Compile: ⚠️ uncompiled (structural check only -- suricata not installed) | Confidence: medium**
<!-- audit: structural check passed: dot-notation buffers (http.method, http.uri, http.request_body), required fields present, flow keyword present. sqllookup is a distinctive parameter name but could appear in legitimate API usage. -->

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - HaloPSA Halo2Shell POST to /api/Tickets with sqllookup"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/api/Tickets"; nocase; fast_pattern; http.request_body; content:"sqllookup"; nocase; classtype:web-application-attack; reference:url,www.huntress.com/blog/halo2shell-halopsa; metadata:author Actioner, created_at 2026-12-28; sid:2100202; rev:1;)
```

### Suricata Rule 3: POST to EmailTemplate Preview

Detects HTTP POST to the `/api/EmailTemplate/preview` endpoint, the code execution trigger in the Halo2Shell chain. This rule will fire on legitimate administrator use of the email template preview feature; it is best deployed as a correlation indicator alongside other Halo2Shell rules rather than as a standalone high-priority alert.

**Compile: ⚠️ uncompiled (structural check only -- suricata not installed) | Confidence: medium**
<!-- audit: structural check passed: dot-notation buffers (http.method, http.uri), required fields present, flow keyword present. Legitimate admin preview use possible but uncommon. -->

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - HaloPSA Halo2Shell POST to EmailTemplate Preview"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/api/EmailTemplate/preview"; fast_pattern; classtype:web-application-attack; reference:url,www.huntress.com/blog/halo2shell-halopsa; metadata:author Actioner, created_at 2026-12-28; sid:2100203; rev:1;)
```

### Snort Rule 1: Halo2Shell Default User-Agent

Detects the default Halo2Shell PoC user-agent in HTTP traffic. Caveat: trivially evaded by changing the user-agent string.

**Compile: ⚠️ uncompiled (structural check only -- snort not installed) | Confidence: high**
<!-- audit: structural check passed: underscore buffers (http_header), comma-separated modifiers, required fields (msg, sid, rev), flow keyword present, http service protocol. -->

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - HaloPSA Halo2Shell Default User-Agent"; flow:established, to_server; http_header; content:"Halo2Shell", fast_pattern; classtype:web-application-attack; reference:url,www.huntress.com/blog/halo2shell-halopsa; metadata:author Actioner, created 2026-12-28; sid:2100201; rev:1;)
```

### Snort Rule 2: POST to /api/Tickets with sqllookup

Detects HTTP POST to `/api/Tickets` with `sqllookup` in the request body for the initial exploit step.

**Compile: ⚠️ uncompiled (structural check only -- snort not installed) | Confidence: medium**
<!-- audit: structural check passed: underscore buffers (http_method, http_uri, http_client_body), required fields present, flow keyword present, http service protocol, comma-separated modifiers. -->

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - HaloPSA Halo2Shell POST to /api/Tickets with sqllookup"; flow:established, to_server; http_method; content:"POST"; http_uri; content:"/api/Tickets", nocase, fast_pattern; http_client_body; content:"sqllookup", nocase; classtype:web-application-attack; reference:url,www.huntress.com/blog/halo2shell-halopsa; metadata:author Actioner, created 2026-12-28; sid:2100202; rev:1;)
```

### Snort Rule 3: POST to EmailTemplate Preview

Detects HTTP POST to the `/api/EmailTemplate/preview` endpoint triggering code execution. This rule will fire on legitimate administrator use of the email template preview feature; it is best deployed as a correlation indicator alongside other Halo2Shell rules rather than as a standalone high-priority alert.

**Compile: ⚠️ uncompiled (structural check only -- snort not installed) | Confidence: medium**
<!-- audit: structural check passed: underscore buffers (http_method, http_uri), required fields present, flow keyword present, http service protocol, comma-separated modifiers. -->

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - HaloPSA Halo2Shell POST to EmailTemplate Preview"; flow:established, to_server; http_method; content:"POST"; http_uri; content:"/api/EmailTemplate/preview", fast_pattern; classtype:web-application-attack; reference:url,www.huntress.com/blog/halo2shell-halopsa; metadata:author Actioner, created 2026-12-28; sid:2100203; rev:1;)
```

## Lessons Learned

1. **MSP supply chain remains a critical target.** PSA and RMM platforms are force multipliers for attackers; a single pre-auth RCE can cascade to hundreds of downstream organizations through stored credentials and integration tokens.

2. **Anonymous API endpoints are high-risk attack surface.** The root cause -- unauthenticated access to a SQL lookup function -- is a fundamental access control failure. Any internet-facing application exposing anonymous endpoints to backend data stores should be scrutinized through threat modeling.

3. **HTML rendering engines are code execution risks.** Bundling tools like `wkhtmltoimage` that can execute arbitrary HTML (including JavaScript that launches processes) creates an inherent code execution pathway whenever user-controlled input reaches the renderer.

4. **Public PoC release before patch availability compresses response time to near-zero.** The ~4 hours between public exploit release and the vendor taking the platform offline is a dangerously narrow window, and self-hosted instances remain exposed until manually patched.

5. **Patching alone does not remediate.** As noted by multiple security firms, upgrading does not remove unauthorized API applications, compromised credentials, or persistence mechanisms established before the patch. Post-patch forensic review is mandatory.

## Sources

- [Huntress Blog: Halo2Shell - HaloPSA](https://www.huntress.com/blog/halo2shell-halopsa) -- primary technical analysis of the exploit chain, IOCs, process tree, and detection guidance
- [The Hacker News: Halo Takes Its Entire Hosted PSA Platform Offline](https://thehackernews.com/2026/12/halo-takes-its-entire-hosted-psa.html) -- incident timeline, vendor response, impact assessment, and remediation guidance from multiple security firms

---
*Report generated by Actioner*
