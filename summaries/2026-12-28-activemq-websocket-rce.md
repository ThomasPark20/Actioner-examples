# Technical Analysis Report: Apache ActiveMQ Classic WebSocket Unauthenticated RCE (CVE-2026-149118)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-28
Version: 1.0

## Executive Summary

CVE-2026-149118 is a critical unauthenticated remote code execution vulnerability in Apache ActiveMQ Classic affecting versions 5.14.0 through 5.19.12 and 6.0.0 through 6.4.0. The flaw resides in the WebSocket subprotocol negotiation logic within the `WSServlet` class: the broker treats client-supplied `Sec-WebSocket-Protocol` header values as transport URI schemes without sufficient validation. An attacker can craft a WebSocket upgrade request that causes the broker to invoke unintended transport factories (notably the `vm` transport) and load attacker-controlled broker configuration from a remote URL, achieving code execution with the privileges of the broker process -- all before authentication or authorization checks apply.

The vulnerability requires a WS (`ws://`) or WSS (`wss://`) transport connector to be enabled and reachable, which is **not** the default configuration. However, earlier ActiveMQ releases (5.19.6, 6.2.5 and prior) shipped with the WebSocket connector enabled and listening on all interfaces at port 61614, so brokers that preserved older configuration files through upgrades remain exposed. Apache rates this vulnerability as Critical (CWE-470). Fixed in versions 5.19.13 and 6.4.1 (released 2026-12-20). No confirmed in-the-wild exploitation or CISA KEV listing as of 2026-12-28.

## Background: Apache ActiveMQ Classic

Apache ActiveMQ is one of the most widely deployed open-source enterprise message brokers, providing JMS, AMQP, STOMP, MQTT, and OpenWire protocol support. ActiveMQ Classic (the original branch, distinct from ActiveMQ Artemis) is used extensively in enterprise middleware stacks for asynchronous messaging, event-driven architectures, and application integration. The WebSocket transport connector was introduced in version 5.14.0 to enable browser-based and lightweight clients to connect using the WebSocket protocol over HTTP/HTTPS.

A prior critical RCE in ActiveMQ (CVE-2023-46604, OpenWire deserialization) was widely exploited in the wild and was used to deploy ransomware. The current vulnerability follows a series of 17 CVE records published by Apache for ActiveMQ Classic in late December 2026, including CVE-2026-149146 (wildcard subscription authorization bypass).

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-20 | Apache releases ActiveMQ Classic 5.19.13 and 6.4.1 with the fix (commit 795489eb) |
| 2026-12-26 | Apache publishes CVE-2026-149118 advisory to the users mailing list |
| 2026-12-27 | CVE record published at cve.org |
| 2026-12-28 | The Hacker News and multiple security outlets report on the vulnerability |
| 2026-12-28 | A PoC listing appears on Sploitus (unverified; targets `Sec-WebSocket-Protocol`) |

## Root Cause: Unrestricted Transport-Factory Selection in WebSocket Subprotocol Negotiation

The `WSServlet` class in the `activemq-http` module processes WebSocket upgrade requests and uses the client-offered subprotocol names to determine which messaging transport to use. Prior to the fix, the selection logic was overly permissive:

1. Values starting with `mqtt` were treated as MQTT (e.g., `mqtt-fake` would match)
2. Values containing `stomp` were treated as STOMP (e.g., `not-stomp` would match)
3. All other values fell through to `findWSTransport`, which attempted to use each offered value as a transport URI scheme

This allowed an attacker to supply a crafted `Sec-WebSocket-Protocol` value that would be interpreted as a transport URI, specifically targeting the `vm` transport factory.

## Technical Analysis of the Malicious Payload

### 1. WebSocket Upgrade Request with Crafted Subprotocol

The attack begins with a standard HTTP WebSocket upgrade request to the broker's WS or WSS connector (commonly port 61614). The critical manipulation is in the `Sec-WebSocket-Protocol` header, which carries a URI-like value instead of a legitimate protocol name (mqtt, mqttv3.1, v12.stomp, amqp).

The `HttpTransportUtils.generateWsRemoteAddress` method appends `+ws://` or `+wss://` plus the client's address and port to the offered value. By including a trailing fragment marker (`#`) in the offered value, the appended suffix is ignored during URI parsing, allowing the attacker's string to be parsed as the full transport URI.

### 2. Transport Factory Abuse via VM Transport

`TransportFactory.findTransportFactory` selects a transport factory by the URI scheme. When the attacker supplies a `vm://` URI, the `VMTransportFactory.doConnect` method is invoked. This factory reads a `brokerConfig` query parameter from the URI and passes it to `BrokerFactory.createBroker`.

### 3. Remote Configuration Loading and Code Execution

`PropertiesBrokerFactory.loadProperties` loads a properties file from the URI's scheme-specific part, which can be a remote HTTP/HTTPS URL. The loaded configuration is applied to a new nested `BrokerService` instance. Through Java bean property manipulation in the configuration, arbitrary code execution is achievable. This entire chain executes before the broker applies any authentication or authorization checks to the connecting client.

### 4. The Fix (Commit 795489eb)

The fix in commit 795489eb ("Validate WebSocket subprotocol names") makes the following changes:
- **Removes** the `findWSTransport` method entirely
- **Restricts** subprotocol matching to exact known values (`mqtt`, `mqttv3.1`, `v12.stomp`, `amqp` and their protocol-set variants)
- **Adds** AMQP as a first-class WebSocket subprotocol via a new `createAmqpTransport` method
- **Returns HTTP 400** ("Unsupported WebSocket subprotocol") for any unrecognized subprotocol value

## Indicators of Compromise (IOCs)

> **Note:** No network-level IOCs (attacker IPs, domains, file hashes) have been published for this CVE as of 2026-12-28. The indicators below are limited to vulnerable software versions and observable network patterns associated with exploitation attempts.

### Package / Software Level

| Package / Component | Vulnerable Version | Description |
|---------------------|-------------------|-------------|
| org.apache.activemq:activemq-http | 5.14.0 - 5.19.12 | Contains vulnerable `WSServlet` class |
| org.apache.activemq:activemq-http | 6.0.0 - 6.4.0 | Contains vulnerable `WSServlet` class |
| org.apache.activemq:activemq-broker | 5.14.0 - 5.19.12 | Broker with `VMTransportFactory` / `BrokerFactory` chain |
| org.apache.activemq:activemq-broker | 6.0.0 - 6.4.0 | Broker with `VMTransportFactory` / `BrokerFactory` chain |

### Network

| Type | Value | Context |
|------|-------|---------|
| Port | 61614/tcp | Default ActiveMQ WebSocket connector port |
| Port | 61615/tcp | Common alternative ActiveMQ WSS connector port |
| Header | `Sec-WebSocket-Protocol` containing URI-like values | Exploit delivery via crafted subprotocol |
| Header | `Sec-WebSocket-Protocol` containing `vm://` | Specific transport factory abuse |
| Header | `Sec-WebSocket-Protocol` containing `brokerConfig` | Configuration loading parameter |

### Behavioral

- WebSocket upgrade requests to ActiveMQ ports with `Sec-WebSocket-Protocol` values that are not one of the known legitimate subprotocols: `mqtt`, `mqttv3.1`, `v12.stomp`, `stomp`, `amqp`
- Unexpected outbound HTTP/HTTPS requests from the ActiveMQ broker process to fetch `.properties` files from external hosts
- Creation of nested/additional broker instances visible in JMX or broker logs (`BrokerRegistry`)
- Child processes spawned by the ActiveMQ Java process (shells, interpreters, download utilities)

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Exploitation of the ActiveMQ WebSocket connector, an internet-reachable service, via crafted HTTP upgrade request |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Post-exploitation: attacker-supplied broker configuration can execute system commands via Java bean properties |
| T1105 | Ingress Tool Transfer | The broker fetches attacker-controlled configuration from a remote URL as part of the exploit chain |

## Impact Assessment

**Breadth:** Apache ActiveMQ is widely deployed in enterprise environments. While the WebSocket connector is not enabled by default in recent versions, brokers running older configurations (especially those upgraded from 5.19.6 or 6.2.5 or earlier) may have the connector active. The vulnerability has existed since version 5.14.0, spanning approximately 10+ years of releases.

**Depth:** Successful exploitation achieves arbitrary code execution with the full privileges of the ActiveMQ broker process. This typically provides access to all messages, queues, and topics, as well as the ability to pivot within the network. If the broker runs as root or a privileged service account (common in production deployments), the impact extends to full system compromise.

**Stealth:** Default broker logs do not record request headers including `Sec-WebSocket-Protocol`, so a single exploitation attempt may leave no trace in standard logs. Jetty request logs (if enabled) record request lines and status codes but not the subprotocol header. Detection requires network-level monitoring or enhanced application logging.

## Detection & Remediation

### Immediate Detection

**Check if WebSocket connector is enabled:**
```bash
# Search ActiveMQ configuration for WS/WSS connectors
grep -rn 'ws://' /opt/activemq/conf/activemq.xml /etc/activemq/activemq.xml 2>/dev/null
grep -rn 'wss://' /opt/activemq/conf/activemq.xml /etc/activemq/activemq.xml 2>/dev/null
```

**Check ActiveMQ version:**
```bash
# Check running version
/opt/activemq/bin/activemq --version 2>/dev/null
# Or check the JAR
ls -la /opt/activemq/lib/activemq-broker-*.jar 2>/dev/null
```

**Check for unexpected nested brokers (JMX):**
```bash
# If JMX is enabled, check for unexpected broker names
jcmd $(pgrep -f activemq) Thread.print | grep BrokerService
```

**Check for unexpected outbound connections from the broker process:**
```bash
# Linux: check outbound connections from the ActiveMQ Java process
ss -tnp | grep $(pgrep -f activemq) | grep -E ':80 |:443 |:8080 '
```

### Remediation

1. **Upgrade immediately** to ActiveMQ Classic 5.19.13 or 6.4.1
2. **Verify configuration post-upgrade**: ensure `activemq.xml` reflects the new version and that no WS/WSS connectors are unintentionally enabled from an older configuration
3. **Disable WS/WSS connectors** if not needed: comment out or remove `<transportConnector>` entries with `ws://` or `wss://` URIs
4. **Restrict network access** to the WebSocket connector port (61614/61615) if the connector must remain active -- allow only trusted client networks
5. **Rotate credentials** for any broker-managed secrets if exploitation is suspected
6. **Review broker logs and JMX** for signs of nested broker creation or unexpected configuration changes

### Long-Term Hardening

- Implement network segmentation so message broker ports are only reachable from authorized application servers
- Enable Jetty request logging for the WebSocket connector to capture HTTP upgrade requests
- Deploy network IDS/IPS rules (see Detection Rules below) to detect exploitation attempts
- Maintain a configuration management process that tracks `activemq.xml` changes and prevents drift from hardened baselines
- Disable transport connectors that are not in active use (OpenWire, AMQP, STOMP, MQTT, WebSocket)
- Run the ActiveMQ process under a dedicated low-privilege service account, never as root

## Detection Rules

These rules target the specific exploitation mechanism of CVE-2026-149118: abuse of the `Sec-WebSocket-Protocol` header to trigger transport-factory selection and remote configuration loading on ActiveMQ WebSocket connectors. Detection for this CVE is primarily at the network layer (Suricata/IDS) because the exploit payload resides in the `Sec-WebSocket-Protocol` HTTP header, which is not captured by standard endpoint or proxy log sources used in Sigma rules. Sigma detection would require custom log parsing pipelines that expose arbitrary HTTP headers, which is outside the scope of standard logsource categories. All rules require tuning for the target environment; adjust destination ports if the WebSocket connector runs on a non-default port.

### Sigma Coverage Gap

No Sigma rules are provided for this CVE. The exploit payload is delivered in the `Sec-WebSocket-Protocol` HTTP header, which is not captured by standard Sigma logsource categories (`proxy`, `webserver`, `network_connection`). Standard proxy-log fields (`cs-uri-query`, `cs-uri-stem`, `c-uri`) do not include arbitrary HTTP request headers. Behavioral post-exploitation rules (e.g., "outbound HTTP from Java process" or "shell spawned by Java process") were evaluated and rejected because they key on zero CVE-2026-149118-specific artifacts and would fire on any ActiveMQ exploit, legitimate broker operations, or init scripts.

Organizations requiring host-level detection should implement one of the following:

- **Custom log parsing**: Configure the web server (Jetty) or a reverse proxy fronting ActiveMQ to log the `Sec-WebSocket-Protocol` header as a named field, then write Sigma rules against that custom field with an appropriate pipeline mapping.
- **Application-level logging**: Enable ActiveMQ Jetty request logging with custom header capture and monitor for `vm://` or `brokerConfig` in the subprotocol field.
- **Network-layer detection**: Deploy the Suricata rules below, which are the primary detection surface for this CVE.

### Suricata Rule 1: VM Transport in Sec-WebSocket-Protocol

Detects WebSocket upgrade requests to ActiveMQ port 61614 with `vm://` in the `Sec-WebSocket-Protocol` header, the specific transport factory abuse used in CVE-2026-149118. High-fidelity for this specific exploit vector.

**Compile status:** ⚠️ uncompiled (structural check only; suricata not installed) | **Confidence:** medium

> **Port note:** This rule targets port 61614 (default WS connector). If the broker also runs a WSS connector on port 61615, duplicate this rule with the destination port changed to 61615. Some deployments may use entirely custom ports.

<!-- audit: Structural validation passed: msg, sid, rev, flow present; dot-notation sticky buffers used; parentheses balanced. The http.header buffer is used for broad compatibility. The content match for "vm://" is highly specific to this exploit's transport-factory abuse pattern but may need port adjustment if the WebSocket connector runs on a non-default port. SID 2100201 in Actioner custom range. -->

```
alert http any any -> $HOME_NET 61614 (msg:"Actioner - ActiveMQ WebSocket Upgrade with VM Transport in Subprotocol (CVE-2026-149118)"; flow:established,to_server; http.method; content:"GET"; http.header; content:"Upgrade"; content:"websocket"; nocase; content:"Sec-WebSocket-Protocol"; content:"vm://"; fast_pattern; classtype:web-application-attack; reference:url,thehackernews.com/2026/12/critical-apache-activemq-flaw-allows.html; reference:cve,2026-149118; metadata:author Actioner, created_at 2026-12-28; sid:2100201; rev:1;)
```

### Suricata Rule 2: brokerConfig in Sec-WebSocket-Protocol

Detects WebSocket upgrade requests to ActiveMQ port 61614 with `brokerConfig` in the headers, indicating an attempt to load remote broker configuration through the CVE-2026-149118 exploit chain.

**Compile status:** ⚠️ uncompiled (structural check only; suricata not installed) | **Confidence:** medium

> **Port note:** This rule targets port 61614 (default WS connector). If the broker also runs a WSS connector on port 61615, duplicate this rule with the destination port changed to 61615. Some deployments may use entirely custom ports.

<!-- audit: Structural validation passed: msg, sid, rev, flow present; dot-notation sticky buffers used; parentheses balanced. The "brokerConfig" string is a VMTransportFactory query parameter specific to the exploit chain. May need port adjustment for non-default WebSocket connector ports. SID 2100202 in Actioner custom range. -->

```
alert http any any -> $HOME_NET 61614 (msg:"Actioner - ActiveMQ WebSocket Subprotocol with brokerConfig Parameter (CVE-2026-149118)"; flow:established,to_server; http.method; content:"GET"; http.header; content:"Upgrade"; content:"websocket"; nocase; content:"Sec-WebSocket-Protocol"; content:"brokerConfig"; fast_pattern; classtype:web-application-attack; reference:url,blog.ostorlab.co/activemq-websocket-flaw-rce-cve-2026-149118.html; reference:cve,2026-149118; metadata:author Actioner, created_at 2026-12-28; sid:2100202; rev:1;)
```

## Lessons Learned

1. **WebSocket subprotocol negotiation is an underexamined attack surface.** The root cause -- treating user-supplied protocol names as URI schemes for class/factory selection -- is a classic CWE-470 pattern, but its occurrence in WebSocket negotiation is unusual and likely escaped code review because the WebSocket transport was treated as a simple wire-protocol wrapper.

2. **Configuration drift amplifies vulnerability exposure.** While recent ActiveMQ versions ship with the WebSocket connector disabled, the vulnerability's real-world impact depends on how many production brokers preserved older `activemq.xml` files that had the connector enabled by default. This is a recurring pattern in long-lived enterprise software.

3. **Pre-authentication attack surfaces deserve special scrutiny.** The entire exploit chain executes before the broker applies authentication or authorization. Any code path that processes untrusted input before authentication is complete represents a critical attack surface that should be identified and hardened proactively.

4. **Detection gap in broker-level logging.** Default ActiveMQ logs do not record HTTP request headers for WebSocket upgrade requests, creating a blind spot for forensic investigation. Organizations running ActiveMQ should enable Jetty request logging and consider deploying network-level detection (IDS/IPS) for the WebSocket connector ports.

## Sources

<!-- Every source MUST be a markdown link [Name](URL). A source without a URL is a bug. -->

- [The Hacker News - Critical Apache ActiveMQ Flaw](https://thehackernews.com/2026/12/critical-apache-activemq-flaw-allows.html) -- primary news report with vulnerability overview, affected versions, and context on related CVEs
- [CVE Record: CVE-2026-149118](https://www.cve.org/CVERecord?id=CVE-2026-149118) -- official CVE record
- [HOL.org Technical Analysis](https://hol.org/blog/apache-activemq-149118-websocket-rce) -- detailed technical writeup covering attack mechanism, detection opportunities, and mitigation
- [Ostorlab Advisory](https://blog.ostorlab.co/activemq-websocket-flaw-rce-cve-2026-149118.html) -- in-depth technical analysis of the vulnerable code path: WSServlet, findWSTransport, HttpTransportUtils, VMTransportFactory, PropertiesBrokerFactory
- [ForeThreat Coverage](https://forethreat.com/news/apache-activemq-cve-2026-149118-websocket-unauthenticated-rce/) -- vulnerability tracking with exploitation status and CISA KEV status
- [Mallory.ai Vulnerability Tracker](https://mallory.ai/vulnerabilities/CVE-2026-149118) -- aggregated CVE data with CWE classification and cross-references
- [GitHub Commit 795489eb](https://github.com/apache/activemq/commit/795489eb) -- the fix commit: "Validate WebSocket subprotocol names (#2982)"
- [Apache ActiveMQ Security Advisories](https://activemq.apache.org/components/classic/security) -- official security advisory listing
- [Sploitus PoC Listing](https://sploitus.com/exploit?id=2E1236F3-AC9E-52CE-9B90-20B9EBCBCC37) -- unverified PoC exploit listing targeting Sec-WebSocket-Protocol header (treat with caution)

---
*Report generated by Actioner*
