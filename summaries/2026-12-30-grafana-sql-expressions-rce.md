# Technical Analysis Report: Grafana CVE-2026-142621 — SQL Expressions RCE via Memory Corruption (2026-12-30)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-30
Version: 1.0 (FINAL)

## Executive Summary

CVE-2026-142621 is a **critical remote code execution** vulnerability in Grafana's SQL Expressions feature, rated **CVSS 4.0 9.2 (Critical)** by Grafana Labs (CNA). A race condition in the embedded go-mysql-server SQL engine corrupts server memory when a crafted SQL expression containing a **recursive common table expression (CTE) inside a grouped query** is submitted via `POST /api/ds/query`. The flaw is reachable by any user with the **Viewer role** and by **unauthenticated visitors** where anonymous Viewer access is enabled — the lowest privilege tier in Grafana. Exploitation can crash the Grafana server (denial of service) and may allow arbitrary code execution as the Grafana process (CWE-362, improper synchronization).

SQL Expressions are **enabled by default from Grafana 13.1.0**. Earlier versions back to 12.1.x are affected only when the `sqlExpressions` feature toggle is explicitly enabled. Grafana released patches across six supported branches: **12.4.18, 13.0.16, 13.1.13, 13.2.9, 13.3.4, and 13.4.1**. The 12.1, 12.2, and 12.3 branches are end-of-life and will not receive patches. A workaround exists: set `sqlExpressions = false` under `[feature_toggles]` in `grafana.ini`.

Public crash-oriented PoC code exists. No confirmed exploitation in the wild has been reported as of this writing, and CISA has judged the flaw "not automatable." The vulnerability was reported by **OpenAI** and disclosed December 22, 2026. The Canadian Centre for Cyber Security echoed the warning in [advisory AV26-1303](https://cyber.gc.ca/en/alerts-advisories/grafana-security-advisory-av26-1303) on December 24, 2026.

## Background: Grafana SQL Expressions

Grafana is a widely deployed open-source observability and dashboarding platform. **SQL Expressions** is a feature that lets users run MySQL-dialect SQL against datasource query results directly on the Grafana server — after the datasource returns data and before it reaches the browser. Under the hood, Grafana embeds a fork of `go-mysql-server` to execute these expressions. The feature drives dashboard panels, alerting rules, and recording rules. It is configured via the `sqlExpressions` feature toggle and exposed through the `POST /api/ds/query` API endpoint using the special `__expr__` datasource identifier with a `sql` query type.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-22 | Grafana publishes security advisory for CVE-2026-142621; patches released across six branches |
| 2026-12-23 | The Hacker News reports on the vulnerability |
| 2026-12-23 | Public crash PoC repositories appear on GitHub |
| 2026-12-24 | CCCS publishes advisory AV26-1303 |
| 2026-12-30 | This report drafted |

## Root Cause: Race Condition in go-mysql-server Grouped Query Processing

The SQL Expressions engine uses `go-mysql-server`, a pure-Go MySQL-compatible SQL engine, to evaluate user-supplied SQL against in-memory data frames. When processing a grouped query (`GROUP BY`), the engine spawns a **producer goroutine** (which reads rows from the child iterator and evaluates the WHERE clause) and a **consumer goroutine** (which computes group keys and updates aggregate buffers). These goroutines share state **without proper synchronization**. A recursive CTE (`WITH RECURSIVE`) amplifies the timing window by producing rows in an iterative pattern that reliably races the producer and consumer.

The resulting memory corruption can:

1. **Crash the server** with Go runtime panics (`unexpected fault address`, `slice bounds out of range`, `concurrent map` errors).
2. Potentially allow **arbitrary code execution** as the Grafana process, though no public source has demonstrated reliable code execution (only denial of service).

## Technical Analysis of the Malicious Payload

### 1. Exploit Delivery

The exploit is delivered as a standard Grafana API request:

- **Endpoint:** `POST /api/ds/query`
- **Content-Type:** `application/json`
- **Authentication:** Viewer-role session cookie or API key; or no authentication where anonymous Viewer access is enabled
- **Payload structure:** A JSON body with a `queries` array containing an entry that targets the `__expr__` datasource with `type: "sql"` and an `expression` field containing the malicious SQL

The distinctive SQL pattern combines:
- `WITH RECURSIVE` — a recursive common table expression
- `GROUP BY` — a grouped aggregation query

These two constructs together trigger the race condition in the grouped query processing path.

### 2. Server-Side Execution

SQL Expressions execute entirely server-side. The embedded `go-mysql-server` engine processes the recursive CTE, which spawns producer/consumer goroutines that race on shared state. The memory corruption manifests as Go runtime panics or, potentially, controlled memory overwrites.

### 3. C2 Infrastructure

Not applicable in the current threat landscape. This is a vulnerability disclosure, not a malware campaign. If exploited for RCE, post-exploitation C2 would depend on the attacker's tooling — the Grafana process runs as a Linux service (typically `grafana` user) and could be used to establish outbound connections, spawn child processes, or access the Grafana database and configuration (including datasource credentials).

### 4. Platform-Specific Behavior

#### Linux (Primary Deployment Target)
- Grafana typically runs as the `grafana` user via systemd
- Successful RCE yields access to `grafana.ini` (datasource credentials, SMTP, LDAP, OAuth secrets), the Grafana SQLite/PostgreSQL/MySQL database, and network connectivity
- Child processes (`sh`, `bash`, `python`, `curl`, `wget`) spawned by the Grafana PID are a post-exploitation indicator

#### Windows / Docker / Kubernetes
- Same API surface and vulnerability; impact scoped to the process's runtime privileges
- In containerized deployments, impact is bounded by the container's capabilities and network policies

### 5. Anti-Forensics / Evasion Techniques

The exploit request is a valid HTTP POST to a standard Grafana API endpoint using legitimate JSON structure. It blends with normal dashboard traffic. If the attacker achieves only a crash (DoS), the primary evidence is Grafana error logs and process restart events — which may be attributed to bugs or resource issues. If RCE is achieved in-process (without spawning child processes), host-level forensic artifacts may be minimal.

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation where applicable. Network indicators below are API path patterns, not external infrastructure.

### Package / Software Level

| Package / Component | Vulnerable Version | Description |
|---------------------|--------------------|-------------|
| Grafana OSS | < 12.4.18 (12.4.x); < 13.0.16 (13.0.x); < 13.1.13 (13.1.x); < 13.2.9 (13.2.x); < 13.3.4 (13.3.x); < 13.4.1 (13.4.x) | SQL Expressions race condition / memory corruption |
| Grafana Enterprise | Same version ranges as OSS | Same vulnerability |
| Grafana 12.1.x, 12.2.x, 12.3.x | All versions (EOL, unpatched) | Vulnerable if `sqlExpressions` toggle is enabled |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| N/A | — | — | No file-level artifact; this is a network-exploitable vulnerability |

### Network

| Type | Value | Context |
|------|-------|---------|
| API Path | `/api/ds/query` | Target endpoint for SQL expression queries |
| Datasource ID | `__expr__` | Built-in expression datasource used in exploit payloads |
| SQL Pattern | `WITH RECURSIVE` + `GROUP BY` | Distinctive SQL constructs that trigger the race condition |

### Behavioral

- **Grafana crash logs:** `unexpected fault address`, `fatal error: fault`, `fatal error: concurrent map`, `panic recovered: slice bounds out of range`
- **SQL engine errors:** `go-mysql-server`, `SSE.ExecuteGMSQuery`, `SQL expression for refId`
- **Service lifecycle anomalies:** Repeated `Main process exited` / `Started Grafana` / `Stopped Grafana` systemd events indicating crash-restart loops
- **Post-exploitation (if RCE achieved):** Child processes (`sh`, `bash`, `python`, `perl`, `curl`, `wget`) spawned by the Grafana PID; unexpected outbound connections from the Grafana process; reads of `/etc/grafana/grafana.ini` or the Grafana database by non-Grafana processes
- **Reverse proxy indicators:** HTTP 502 responses on Grafana routes following a crash

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Exploitation of Grafana's /api/ds/query endpoint, reachable by Viewer-role users and anonymous visitors |
| T1499.004 | Endpoint Denial of Service: Application or System Exploitation | Memory corruption crash via crafted SQL expression causes Grafana server DoS |
| T1059 | Command and Scripting Interpreter | Theoretical post-exploitation: if RCE is achieved (not yet demonstrated), attacker could execute commands as the Grafana process |

## Impact Assessment

Grafana is deployed extensively across enterprises, cloud environments, and OT/ICS monitoring stacks. The combination of **Viewer-level access** (or unauthenticated access where anonymous Viewer is enabled) with a **CVSS 9.2 Critical** rating and **default-on status from 13.1.0** makes this a high-priority patch. However, CISA has judged the flaw **not automatable**, and no confirmed in-the-wild exploitation exists as of this writing. The public PoC demonstrates denial of service (crash) but not reliable code execution.

**Key risk factors:**
- Grafana instances exposed to the internet with anonymous access enabled are at highest risk
- Internal Grafana instances are exploitable by any authenticated Viewer — a very low privilege bar
- Datasource credentials stored in Grafana configuration are at risk if RCE is achieved
- Alerting and recording rules depend on SQL Expressions, so disabling the toggle may break operational monitoring

## Detection & Remediation

### Immediate Detection

**Version check:**
```bash
# Check running Grafana version via API
curl -s https://<grafana-host>/api/health | jq '.version'

# Check if SQL expressions toggle is active
curl -s https://<grafana-host>/api/frontend/settings | jq '.featureToggles.sqlExpressions'
```

**Log review (Grafana server logs):**
```bash
# Check for crash indicators
grep -E 'unexpected fault address|fatal error: (fault|concurrent map)|panic recovered|SIGSEGV' /var/log/grafana/grafana.log

# Check for SQL expression engine errors
grep -E 'go-mysql-server|SSE\.ExecuteGMSQuery|SQL expression for refId' /var/log/grafana/grafana.log

# Check for unexpected restarts (systemd)
journalctl -u grafana-server | grep -E 'Main process exited|Started Grafana|Stopped Grafana' | tail -20
```

**Access log review (reverse proxy / web server):**
```bash
# High-volume POST to the query endpoint from single sources
grep 'POST.*/api/ds/query' /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -rn | head -20
```

### Remediation

1. **Patch immediately:** Upgrade to Grafana 12.4.18, 13.0.16, 13.1.13, 13.2.9, 13.3.4, or 13.4.1 (or later), depending on your release line.
2. **Workaround (if patching is delayed):** Set `sqlExpressions = false` under `[feature_toggles]` in `grafana.ini` and restart Grafana. Verify with the `/api/frontend/settings` endpoint. Note: this disables SQL Expressions for panels, alerts, and recording rules.
3. **Disable anonymous access:** Set `enabled = false` under `[auth.anonymous]` in `grafana.ini` or set `GF_AUTH_ANONYMOUS_ENABLED=false` in container environments.
4. **Upgrade EOL branches:** Grafana 12.1.x, 12.2.x, and 12.3.x will not receive patches. Upgrade to a supported release line.
5. **Review Grafana process privileges:** Ensure Grafana runs as a low-privilege user, not root.
6. **Rotate datasource credentials** if there is any evidence of compromise or if the instance was exposed with anonymous Viewer access.

### Long-Term Hardening

- Place Grafana behind authentication-enforcing reverse proxies; never expose anonymous Viewer access to untrusted networks.
- Implement network-level access controls (firewall rules, security groups) limiting who can reach the Grafana API.
- Monitor Grafana process health and crash events via your observability stack.
- Subscribe to [Grafana security advisories](https://grafana.com/security/security-advisories/) for proactive notification.
- Review Grafana RBAC: ensure Viewer accounts are granted only to users who genuinely need them.

## Detection Rules

Three detection rules target the PoC-specific exploit pattern for CVE-2026-142621. The network rules (Sigma webserver, Suricata, Snort) match the distinctive combination of `POST /api/ds/query` with the `__expr__` datasource and recursive CTE / GROUP BY SQL constructs. YARA is not applicable — there are no file-level artifacts.

### Rule 1: Sigma — Grafana SQL Expressions Exploit Attempt (Web Log)

Detects HTTP POST to `/api/ds/query` with `__expr__`, `WITH RECURSIVE`, and `GROUP BY` in the request body — the specific pattern that triggers CVE-2026-142621.

<!-- audit: compile-splunk exit 0, compile-logscale exit 0. sigma check failed due to MITRE ATT&CK data download blocked (HTTP 403 from proxy); syntax validated via sigma convert --without-pipeline -t splunk and -t log_scale, both exit 0. Fields: cs-method, cs-uri-stem, cs-body are standard webserver category fields. cs-body requires request body logging enabled on the web server or WAF. Values are not defanged (detection values must be real). -->

**Status:** compile pass | confidence medium

```yaml
title: Grafana SQL Expressions Exploit Attempt via /api/ds/query
id: 7a3e1f82-d4c9-4b56-a918-2f6e0c8d5b7a
status: experimental
description: >
    Detects HTTP POST requests to Grafana's /api/ds/query endpoint containing
    indicators of CVE-2026-142621 exploitation — the __expr__ datasource combined
    with recursive CTE and GROUP BY constructs that trigger a race condition
    leading to memory corruption and potential RCE.
references:
    - https://grafana.com/security/security-advisories/cve-2026-142621/
    - https://thehackernews.com/2026/12/grafana-patches-critical-sql.html
author: Actioner
date: 2026-12-30
tags:
    - attack.t1190
    - attack.t1499.004
logsource:
    category: webserver
detection:
    selection_method:
        cs-method: 'POST'
    selection_uri:
        cs-uri-stem|contains: '/api/ds/query'
    selection_body:
        cs-body|contains|all:
            - '__expr__'
            - 'WITH RECURSIVE'
            - 'GROUP BY'
    condition: selection_method and selection_uri and selection_body
falsepositives:
    - Legitimate Grafana dashboards using SQL expressions with recursive CTEs and GROUP BY clauses are possible but uncommon
level: high
```

### Rule 2: Sigma — Grafana Server Crash Indicators (Application Log)

Detects Go runtime panic and fault messages in Grafana logs consistent with the memory corruption caused by CVE-2026-142621 exploitation.

<!-- audit: compile-splunk exit 0, compile-logscale exit 0. sigma check failed due to MITRE ATT&CK data download (HTTP 403); syntax validated via sigma convert. logsource product:grafana service:application is a custom logsource — requires pipeline mapping to the organization's Grafana log ingestion. Condition requires both crash signatures AND SQL expression engine context strings (go-mysql-server, SSE.ExecuteGMSQuery) to narrow to CVE-2026-142621-related crashes. Revised from draft per critic: original condition was tautological. -->

**Status:** compile pass | confidence low

```yaml
title: Grafana Server Crash Indicators Suggesting SQL Expressions Exploitation
id: b2d4e6f8-1a3c-5b7d-9e0f-4c8a2d6b1e3f
status: experimental
description: >
    Detects Grafana log entries indicating server crashes consistent with
    CVE-2026-142621 exploitation — memory corruption via the SQL expressions
    race condition. Looks for Go runtime panic and fault messages in Grafana
    application logs.
references:
    - https://grafana.com/security/security-advisories/cve-2026-142621/
    - https://thehackernews.com/2026/12/grafana-patches-critical-sql.html
author: Actioner
date: 2026-12-30
tags:
    - attack.t1499.004
logsource:
    product: grafana
    service: application
detection:
    selection_crash:
        Message|contains:
            - 'unexpected fault address'
            - 'fatal error: fault'
            - 'fatal error: concurrent map'
            - 'panic recovered: slice bounds out of range'
    selection_context:
        Message|contains:
            - 'go-mysql-server'
            - 'SSE.ExecuteGMSQuery'
            - 'SQL expression for refId'
    condition: selection_crash and selection_context
falsepositives:
    - Grafana crashes caused by other bugs or resource exhaustion unrelated to CVE-2026-142621
level: medium
```

### Rule 3: Suricata — CVE-2026-142621 Exploit Pattern (HTTP Payload)

Inspects HTTP request bodies for the specific exploit pattern: POST to `/api/ds/query` with `__expr__`, `WITH RECURSIVE`, and `GROUP BY`.

<!-- audit: suricata -T -S grafana_sql_expr_exploit.rules -l /tmp/actioner-rules exit 0. Uses dot-notation sticky buffers (http.method, http.uri, http.request_body). fast_pattern on http.uri /api/ds/query. distance:0 on body content matches ensures ordering. classtype web-application-attack. -->

**Status:** compile pass | confidence medium

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - CVE-2026-142621 Grafana SQL Expressions Exploit Attempt (recursive CTE + GROUP BY)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/api/ds/query"; fast_pattern; http.request_body; content:"__expr__"; content:"WITH RECURSIVE"; nocase; distance:0; content:"GROUP BY"; nocase; distance:0; classtype:web-application-attack; reference:url,grafana.com/security/security-advisories/cve-2026-142621/; reference:cve,2026-142621; metadata:author Actioner, created_at 2026-12-30, cve CVE-2026-142621; sid:2100101; rev:1;)
```

### Rule 4: Snort 2.9 — CVE-2026-142621 Exploit Pattern

Equivalent of the Suricata exploit rule for Snort 2.9 environments. Uses raw content matching on TCP payload.

<!-- audit: snort -c /etc/snort/snort.conf (rule placed in local.rules) -T exit 0. Snort 2.9 validated. Uses tcp protocol with $HTTP_PORTS, depth:4 for POST method, and sequential content matches. No sticky buffers (Snort 2.9). -->

**Status:** compile pass | confidence medium

```
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - CVE-2026-142621 Grafana SQL Expressions Exploit Attempt"; flow:established,to_server; content:"POST"; depth:4; content:"/api/ds/query"; content:"__expr__"; content:"WITH RECURSIVE"; nocase; content:"GROUP BY"; nocase; classtype:web-application-attack; reference:url,grafana.com/security/security-advisories/cve-2026-142621/; reference:cve,2026-142621; metadata:author Actioner, created 2026-12-30; sid:2100201; rev:1;)
```

### YARA

Not applicable. CVE-2026-142621 is a network-exploitable vulnerability triggered by API requests. No malware samples, dropped files, or distinctive binary artifacts exist for file-based detection.

## Lessons Learned

This vulnerability illustrates several recurring patterns in modern application security:

1. **Low-privilege access, high-impact outcome:** The Viewer role is Grafana's lowest privilege tier, yet it was sufficient to reach a critical RCE. Features that execute user-supplied logic server-side (SQL, scripting, templating) must enforce strict input validation regardless of the caller's role.

2. **Default-on features expand attack surface:** SQL Expressions was enabled by default from 13.1.0, exposing a large installed base without explicit opt-in. Security-sensitive features should default to off or undergo hardening review before becoming defaults.

3. **Concurrency bugs are exploitation-grade:** Race conditions (CWE-362) in Go, Rust, and other "memory-safe" languages can still produce memory corruption when shared mutable state is accessed without synchronization. This is not a buffer overflow in C — it is a logic-level concurrency flaw in a Go codebase.

4. **Detection depends on request body visibility:** The distinctive exploit artifacts (`__expr__`, `WITH RECURSIVE`, `GROUP BY`) appear in the HTTP request body, which is not logged by default in most reverse proxies and web servers. Organizations that enable request body logging (via WAF, API gateway, or proxy configuration) have a significant detection advantage.

## Sources

- [Grafana Security Advisory — CVE-2026-142621](https://grafana.com/security/security-advisories/cve-2026-142621/) — primary vendor advisory with CVSS 4.0 vector, affected versions, and workaround
- [The Hacker News — Grafana Patches Critical SQL Expressions Flaw](https://thehackernews.com/2026/12/grafana-patches-critical-sql.html) — news coverage with version analysis and CISA assessment
- [CCCS Advisory AV26-1303](https://cyber.gc.ca/en/alerts-advisories/grafana-security-advisory-av26-1303) — Canadian Centre for Cyber Security advisory listing affected version ranges
- [Ethiack — CVE-2026-142621 Explained](https://ethiack.com/info-hub/cve-explained/cve-2026-142621) — technical explanation of attack path and API endpoint
- [Rescana — Grafana CVE-2026-142621 Analysis](https://www.rescana.com/post/grafana-cve-2026-142621-sql-expressions-race-condition-rce-upgrade-now) — detection indicators, log patterns, and post-exploitation markers
- [Brandefense — Grafana SQL Expressions RCE](https://brandefense.io/security-news/grafana-sql-expressions-rce-december-2026/) — threat intelligence context and dark-web monitoring
- [Christbowel/CVE-2026-142621-POC (GitHub)](https://github.com/Christbowel/CVE-2026-142621-POC) — public crash PoC with network and log indicators
- [Grafana SQL Expressions Documentation](https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/query-transform-data/sql-expressions/) — feature documentation, configuration limits, and execution engine details
- [Grafana Feature Toggles Reference](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/feature-toggles/) — `sqlExpressions` toggle documentation
- [CISA Vulnrichment — CVE-2026-142621](https://github.com/cisagov/vulnrichment/blob/develop/2026/142xxx/CVE-2026-142621.json) — CISA assessment (not automatable)

---
*Report generated by Actioner*
