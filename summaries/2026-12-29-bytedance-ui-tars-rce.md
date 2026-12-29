# Technical Analysis Report: ByteDance UI-TARS MCP Server Unauthenticated RCE (CVE-2026-81735)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-29
Version: DRAFT 1.1 (revised per critic review)

## Executive Summary

A CVSS 10.0 missing authentication vulnerability (CVE-2026-81735, CWE-306) in ByteDance's UI-TARS-desktop MCP HTTP server packages allows unauthenticated remote command execution. The `mcp-http-server` library defaults to binding on all network interfaces (`::`) without requiring any authentication, exposing JSON-RPC endpoints that include `run_command` and `run_script` tools — which pass input directly to `child_process.exec`. VulnCheck added the CVE to its Known Exploited Vulnerabilities catalog on December 26, 2026, confirming active exploitation in the wild. ByteDance merged a source fix in July 2026 but never published it to npm; the GitHub repository was archived in November 2026. Three npm packages remain vulnerable with over 110,000 combined downloads since the CVE was published.

A secondary DNS rebinding vulnerability (GHSA-h392-jwjc-v348, CVSS 9.6) in the same library allows browser-based exploitation even when the server binds only to localhost, because the server does not validate the HTTP `Host` header and the MCP TypeScript SDK (CVE-2025-66414) does not enable DNS rebinding protection by default.

## Background: ByteDance UI-TARS-desktop

UI-TARS-desktop is an open-source AI agent framework by ByteDance, built around the Model Context Protocol (MCP). It includes MCP servers that expose system tools — command execution, file operations, and browser automation — over HTTP via JSON-RPC 2.0. The project accumulated approximately 39,600 GitHub stars and 4,100 forks before ByteDance archived the repository on November 9, 2026. The server components are distributed as npm packages: `mcp-http-server` (core transport), `@agent-infra/mcp-server-commands` (shell access), and `@agent-infra/mcp-server-filesystem` (file I/O).

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2025-06-24 | Default host binding changed from `127.0.0.1` to `::` in commit `7bbc77b6` |
| 2025-12-02 | CVE-2025-66414 published — MCP TypeScript SDK DNS rebinding protection off by default |
| 2026-06-08 | Pluto Security reports unauthenticated RCE to ByteDance |
| 2026-06-22 | Pluto Security reports DNS rebinding vulnerability |
| 2026-07-01 | ByteDance merges PR #1918 changing default to `127.0.0.1` — no npm release follows |
| 2026-08-27 | CVE-2026-81735 published via VulnCheck |
| 2026-09-25 | VulnCheck confirms exploit developed |
| 2026-11-09 | GitHub repository archived (read-only) |
| 2026-12-26 | CVE-2026-81735 added to VulnCheck KEV — active exploitation confirmed |
| 2026-12-29 | The Hacker News reports on active exploitation |

## Root Cause: Missing Authentication on Network-Exposed MCP Server

### 1. Insecure Default Bind (CVE-2026-81735)

The core vulnerability resides in `startServer.ts` within the `mcp-http-server` package. The server defaults to listening on all interfaces:

```typescript
const HOST = host || '::';
const PORT = Number(port || process.env.PORT || 8080);
```

The `::` address binds to all IPv6 and (via IPv4-mapped addresses) all IPv4 interfaces. Authentication middleware is architecturally supported but never applied by the command or filesystem server entry points — they pass only `host` and `port`, with no middleware. The result: any network-reachable client can call the `/mcp` (POST) and `/sse` (GET) endpoints without credentials.

### 2. Unauthenticated Command Execution

The `run_command` tool in `@agent-infra/mcp-server-commands` passes caller-supplied strings directly to `promisify(child_process.exec)`, executing as the user running the server process. The server runs in stateless mode by default, requiring no session handshake — a single HTTP POST to `/mcp` with a `tools/call` JSON-RPC method is sufficient.

### 3. DNS Rebinding Bypass (GHSA-h392-jwjc-v348)

Even when bound to localhost, the server is exploitable via DNS rebinding because it never validates the `Host` header or rejects requests with an `Origin` header. The MCP TypeScript SDK's `enableDnsRebindingProtection` is off by default (CVE-2025-66414). Testing by Pluto Security confirmed command execution through DNS rebinding on Firefox 152, WebKitGTK 2.52, and from Chrome/Firefox extensions with broad permissions.

### 4. No Patch on npm

ByteDance merged a fix (commit `c2ad42e3eb9b27830db41a3e6f51ca7179d9b168`) changing the default to `127.0.0.1`, but the npm package version remained `1.2.4` both before and after. No new npm release was published. The repository was subsequently archived, making future npm releases unlikely.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation. URLs: `hxxps://`, Domains: `[.]`, IPs: `[.]`, Emails: `[at]`

### Package / Software Level

| Package / Component | Vulnerable Versions | Description |
|---------------------|-------------------|-------------|
| mcp-http-server | 1.2.0 through 1.2.4 (npm) | Core transport library with insecure default bind |
| @agent-infra/mcp-server-commands | 1.2.0 through 1.2.29 (npm) | Exposes `run_command` and `run_script` tools |
| @agent-infra/mcp-server-filesystem | 1.2.0 through 1.2.29 (npm) | Exposes file read/write/list tools |

**Note:** The npm version number (`1.2.4`) does not distinguish patched from unpatched builds. The definitive check is whether the compiled `startServer.js` contains `host || '::'` (vulnerable) vs. `host || '127.0.0.1'` (fixed).

### Behavioral

- **Listening sockets:** Node.js process listening on port 8080 or 8089 on `0.0.0.0` or `::` (all interfaces)
- **Process names in command line:** `mcp-server-commands`, `mcp-server-filesystem`, `mcp-server-browser`
- **HTTP endpoint pattern:** POST requests to `/mcp` with JSON-RPC `tools/call` method containing `run_command` or `run_script` tool names
- **Child process spawning:** Shell processes (`/bin/sh`, `/bin/bash`) spawned as children of a Node.js process serving the MCP endpoint
- **File system artifacts:** `node_modules/mcp-http-server/` directories, particularly `dist/startServer.js` containing `'::'`

### Detection Commands for Responders

```bash
# Find running MCP server processes
ps aux | grep -E 'mcp-server-(commands|filesystem|browser)'

# Find listening Node.js sockets on common MCP ports
lsof -nP -iTCP -sTCP:LISTEN | grep node

# Find installed vulnerable packages
find ~ -path '*/node_modules/mcp-http-server/package.json' 2>/dev/null

# Check if an installed copy has the vulnerable default
grep -n "HOST = host" <path>/mcp-http-server/dist/startServer.js
# A line ending in '::' indicates a vulnerable copy
```

**Note on network IOCs:** No specific attacker IPs, domains, or C2 infrastructure have been published. Pluto Security withheld exploit details due to active exploitation. Detection therefore focuses on identifying vulnerable server instances and exploitation patterns rather than attacker infrastructure.

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | MCP server listens on all interfaces without authentication; attackers send crafted JSON-RPC requests to `/mcp` |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | `run_command` tool passes input to `child_process.exec`, spawning a shell |
| T1189 | Drive-By Compromise | DNS rebinding via malicious web pages targets localhost-bound MCP servers |

**Note:** T1195.001 (Supply Chain Compromise) was considered but excluded. CVE-2026-81735 is a vulnerability in a legitimate package, not an intentional supply chain compromise by ByteDance. The exploitation vector is adequately covered by T1190.

## Impact Assessment

- **Breadth:** Over 110,000 downloads of affected packages since CVE publication (86,603 for `mcp-http-server` alone). The GitHub project has 4,100+ forks.
- **Severity:** CVSS 10.0 — unauthenticated remote code execution as the server's user, with full confidentiality, integrity, and availability impact.
- **Persistence risk:** The archived repository means no vendor-issued npm fix is forthcoming. Vulnerable copies in `node_modules` and npx caches will persist indefinitely.
- **Exploitation status:** Confirmed active exploitation per VulnCheck KEV (December 26, 2026).

## Detection & Remediation

### Immediate Detection

1. Run `ps aux | grep -E 'mcp-server-(commands|filesystem|browser)'` to find running instances.
2. Run `lsof -nP -iTCP -sTCP:LISTEN | grep node` to identify Node.js processes bound to non-localhost addresses on ports 8080/8089.
3. Search for `node_modules/mcp-http-server/` in development environments and CI/CD agents.
4. Inspect `startServer.js` for the `'::'` default — the version number alone does not reveal vulnerability status.

### Remediation

1. **Switch to stdio transport.** Remove `--port` and `--host` flags. Neither vulnerability applies when no HTTP listener is active.
2. **If HTTP is required,** explicitly pass `--host 127.0.0.1` to restrict binding.
3. **Apply Host header validation** and **reject `Origin` headers** to mitigate DNS rebinding. Add authentication middleware.
4. **Build from GitHub source** (post-PR #1918) to get the bind fix, since npm packages remain unpatched.
5. **Consider removal.** The project is archived with no ongoing maintenance. Evaluate alternatives.
6. **Post-compromise:** If a server was ever network-reachable, audit for unexpected child processes and rotate all credentials (SSH keys, cloud tokens, API keys) accessible to the server's user.

### Long-Term Hardening

- Audit all MCP server deployments for bind address and authentication configuration.
- Use network segmentation to prevent internal services from being reachable from untrusted networks.
- Monitor for DNS rebinding in browser environments — enforce Local Network Access policies where supported.
- Pin npm dependencies to source-verified builds rather than registry versions when vendor patch timelines are uncertain.

## Detection Rules

Six detection rules (2 Sigma, 2 Suricata, 2 YARA) target the distinctive artifacts of CVE-2026-81735: the specific package names, MCP endpoint (`/mcp`), JSON-RPC tool names (`run_command`, `run_script`), and the vulnerable default bind pattern. No attacker infrastructure IOCs are available, so all rules are behavioral. The primary caveat across all rules is false positives from legitimate MCP development environments.

> **Sigma compilation note:** Sigma rules were validated with `sigma convert --without-pipeline`, which confirms syntax correctness and backend convertibility but does not verify field-name mapping for a specific SIEM pipeline. Deployers should test with their target pipeline (e.g., `splunk_cim_dm`, `ecs_windows`) to confirm field names resolve correctly.

### Sigma: Vulnerable ByteDance MCP Server Process Execution

Detects execution of the specific vulnerable MCP server packages by Node.js process creation with package names in the command line. **Caveat:** Will fire on legitimate development use of these packages.

<!-- audit: compile-status ✅ (sigma convert --without-pipeline -t splunk exit 0, sigma convert --without-pipeline -t log_scale exit 0); sigma check could not run due to MITRE ATT&CK data fetch blocked by proxy (403); rule structure validated via successful Splunk and LogScale conversion; field names Image and CommandLine are standard Sysmon/process_creation fields; values use endswith for binary path matching and contains for package name matching; no defanged values in detection -->

compile-status: ✅ compiles | confidence: medium

```yaml
title: Vulnerable ByteDance MCP Server Process Execution
id: 7a3b1c4d-5e6f-4a8b-9c0d-1e2f3a4b5c6d
status: experimental
description: >
    Detects execution of ByteDance UI-TARS MCP server packages
    (mcp-server-commands, mcp-server-filesystem, mcp-server-browser)
    which are affected by CVE-2026-81735, a CVSS 10.0 missing
    authentication vulnerability allowing unauthenticated command
    execution when bound to all network interfaces.
references:
    - https://pluto.security/blog/cvss-10-in-bytedance/
    - https://www.vulncheck.com/advisories/ui-tars-desktop-agent-infra-mcp-servers-bind-every-interface-without-authentication-exposing-arbitrary-command-execution
    - https://thehackernews.com/2026/12/hackers-exploit-cvss-100-bytedance-ui.html
author: Actioner
date: 2026-12-29
tags:
    - attack.t1190
    - attack.t1059.004
logsource:
    category: process_creation
    product: linux
detection:
    selection_node:
        Image|endswith:
            - '/node'
            - '/nodejs'
    selection_server:
        CommandLine|contains:
            - 'mcp-server-commands'
            - 'mcp-server-filesystem'
            - 'mcp-server-browser'
            - 'mcp-http-server'
    condition: selection_node and selection_server
falsepositives:
    - Legitimate development use of these MCP servers with proper host binding and authentication
level: medium
```

### Sigma: MCP JSON-RPC tools/call Request to Command Execution Endpoint

Detects HTTP POST requests to `/mcp` containing `tools/call` with `run_command` or `run_script` — the specific exploitation path. **Caveat:** Requires web server logs that capture request bodies (`cs-body`), which many deployments do not log.

<!-- audit: compile-status ✅ (sigma convert --without-pipeline -t splunk exit 0, sigma convert --without-pipeline -t log_scale exit 0); sigma check blocked by proxy; webserver logsource uses IIS/W3C-style field names (cs-uri-stem, cs-method, cs-body); cs-body availability depends on WAF/reverse proxy configuration; rule targets the specific JSON-RPC method and tool names from the Pluto Security disclosure -->

compile-status: ✅ compiles | confidence: medium

```yaml
title: MCP JSON-RPC tools/call Request to Command Execution Endpoint
id: 4c5d6e7f-8a9b-4c0d-1e2f-3a4b5c6d7e8f
status: experimental
description: >
    Detects HTTP POST requests to the /mcp endpoint containing
    JSON-RPC tools/call method invocations for run_command or
    run_script, which are the tool names exposed by the vulnerable
    ByteDance mcp-server-commands package (CVE-2026-81735).
references:
    - https://pluto.security/blog/cvss-10-in-bytedance/
    - https://www.vulncheck.com/advisories/ui-tars-desktop-agent-infra-mcp-servers-bind-every-interface-without-authentication-exposing-arbitrary-command-execution
author: Actioner
date: 2026-12-29
tags:
    - attack.t1190
    - attack.t1059
logsource:
    category: webserver
detection:
    selection_path:
        cs-uri-stem|endswith: '/mcp'
    selection_method:
        cs-method: 'POST'
    selection_body:
        cs-body|contains:
            - 'tools/call'
    selection_tool:
        cs-body|contains:
            - 'run_command'
            - 'run_script'
    condition: selection_path and selection_method and selection_body and selection_tool
falsepositives:
    - Legitimate MCP client applications making authorized tools/call requests
level: high
```

### Suricata: MCP JSON-RPC Exploitation Attempts (CVE-2026-81735)

Network-level detection for HTTP POST requests to `/mcp` containing `run_command` or `run_script` tool invocations. **Caveat:** Suricata must be positioned to inspect traffic to the MCP server (often internal/localhost traffic).

<!-- audit: compile-status ⚠️ uncompiled (suricata not installed); structural validation: dot-notation buffers used (http.method, http.uri, http.request_body), flow present, all options semicolon-terminated, msg/sid/rev present, protocol is http matching buffer usage, endswith modifier used correctly for /mcp path; two rules cover run_command and run_script tool invocations; SSE endpoint rule (sid:2100103) dropped during review due to high FP rate on generic /sse paths -->

compile-status: ⚠️ uncompiled | confidence: medium

```
alert http any any -> $HOME_NET any (msg:"Actioner - MCP JSON-RPC tools/call run_command Exploitation Attempt (CVE-2026-81735)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/mcp"; endswith; http.request_body; content:"tools/call"; content:"run_command"; fast_pattern; classtype:web-application-attack; reference:url,pluto.security/blog/cvss-10-in-bytedance/; reference:cve,2026-81735; metadata:author Actioner, created_at 2026-12-29, affected_product ByteDance_UI-TARS; sid:2100101; rev:1;)

alert http any any -> $HOME_NET any (msg:"Actioner - MCP JSON-RPC tools/call run_script Exploitation Attempt (CVE-2026-81735)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/mcp"; endswith; http.request_body; content:"tools/call"; content:"run_script"; fast_pattern; classtype:web-application-attack; reference:url,pluto.security/blog/cvss-10-in-bytedance/; reference:cve,2026-81735; metadata:author Actioner, created_at 2026-12-29, affected_product ByteDance_UI-TARS; sid:2100102; rev:1;)
```

### YARA: Vulnerable mcp-http-server Code Pattern

File-system detection for the vulnerable `startServer.js` with the `::` default bind, combined with MCP endpoint and transport strings. Use for scanning developer workstations, CI/CD agents, and npm caches.

<!-- audit: compile-status ✅ (yarac exit 0); two rules: first detects vulnerable mcp-http-server source/compiled code via bind pattern + endpoint + transport/exec strings; second detects the @agent-infra/mcp-server-commands package specifically; filesize constraints prevent false positives on large files; string matching uses ascii; no defanged values -->

compile-status: ✅ compiles | confidence: medium

```yara
rule Vuln_ByteDance_MCP_HTTP_Server_Default_Bind_CVE_2026_81735
{
    meta:
        description = "Detects vulnerable ByteDance mcp-http-server code with default bind to all interfaces (::) and no authentication, as seen in CVE-2026-81735"
        author = "Actioner"
        date = "2026-12-29"
        reference = "https://pluto.security/blog/cvss-10-in-bytedance/"
        severity = "critical"
        tlp = "WHITE"

    strings:
        $bind_vuln1 = "host || '::'" ascii
        $bind_vuln2 = "host || \"::\"" ascii
        $bind_vuln3 = "HOST = host || '::'" ascii
        $bind_vuln4 = "HOST = host || \"::\"" ascii
        $endpoint_mcp = "/mcp" ascii
        $endpoint_sse = "/sse" ascii
        $transport1 = "StreamableHTTPServerTransport" ascii
        $transport2 = "SSEServerTransport" ascii
        $exec_func = "child_process" ascii
        $tool_name1 = "run_command" ascii
        $tool_name2 = "run_script" ascii

    condition:
        filesize < 1MB and
        any of ($bind_vuln*) and
        any of ($endpoint*) and
        (any of ($transport*) or any of ($exec_func, $tool_name1, $tool_name2))
}

rule Vuln_ByteDance_MCP_Server_Commands_Package
{
    meta:
        description = "Detects the vulnerable @agent-infra/mcp-server-commands npm package associated with CVE-2026-81735"
        author = "Actioner"
        date = "2026-12-29"
        reference = "https://pluto.security/blog/cvss-10-in-bytedance/"
        severity = "high"
        tlp = "WHITE"

    strings:
        $pkg_name = "@agent-infra/mcp-server-commands" ascii
        $tool1 = "run_command" ascii
        $tool2 = "run_script" ascii
        $exec = "child_process" ascii

    condition:
        filesize < 500KB and
        $pkg_name and
        ($tool1 or $tool2) and
        $exec
}
```

## Lessons Learned

1. **MCP server security defaults matter.** The MCP protocol's HTTP transport mode exposes powerful tools (shell access, file I/O) to the network. Defaulting to all-interface binding without authentication turns every installation into a pre-authenticated RCE endpoint. Framework authors must default to localhost binding and require explicit opt-in for network exposure.

2. **npm release discipline is a supply chain issue.** ByteDance merged a fix on GitHub but never published it to npm, leaving every `npm install` user vulnerable for over five months — and permanently, now that the repository is archived. Version-based vulnerability scanners cannot detect this discrepancy because the version number remained unchanged.

3. **DNS rebinding is a live threat to localhost services.** The assumption that binding to `127.0.0.1` provides security is undermined by DNS rebinding attacks, particularly in older browsers and through browser extensions. MCP server operators must validate `Host` headers and reject `Origin` headers, not just restrict bind addresses.

## Sources

- [Pluto Security — CVSS 10 in ByteDance](https://pluto.security/blog/cvss-10-in-bytedance/) — primary technical disclosure by vulnerability discoverers Yotam Perkal and Avishai Gonen; contains root cause analysis, exploit path details, and remediation guidance
- [VulnCheck Advisory — CVE-2026-81735](https://www.vulncheck.com/advisories/ui-tars-desktop-agent-infra-mcp-servers-bind-every-interface-without-authentication-exposing-arbitrary-command-execution) — CVE assignment, CVSS scoring (10.0), CWE-306, affected versions, and patch commit reference
- [The Hacker News — Hackers Exploit CVSS 10.0 ByteDance UI-TARS Flaw](https://thehackernews.com/2026/12/hackers-exploit-cvss-100-bytedance-ui.html) — news reporting on active exploitation, download statistics, and related vulnerabilities
- [GitHub Advisory — GHSA-w48q-cv73-mx4w (CVE-2025-66414)](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-w48q-cv73-mx4w) — MCP TypeScript SDK DNS rebinding protection default-off advisory
- [ByteDance UI-TARS-desktop GitHub Repository](https://github.com/bytedance/UI-TARS-desktop) — archived source repository containing vulnerable and patched code
- [ByteDance PR #1918](https://github.com/bytedance/UI-TARS-desktop/pull/1918) — the merged but never-released fix changing default bind to `127.0.0.1`

---
*Report generated by Actioner*
