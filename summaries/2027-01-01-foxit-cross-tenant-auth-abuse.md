# Technical Analysis Report: Foxit Admin Console Cross-Tenant Authentication Abuse (2027-01-01)

Prepared by: Actioner (CTI / Detection Engineering)
Classification: TLP:CLEAR
Date: 2027-01-01
Version: 1.0 (DRAFT)

## Executive Summary

On January 1, 2027, Foxit confirmed a coordinated attack exploiting a cross-tenant authorization vulnerability in its cloud-based Admin Console, which manages enterprise PDF deployments and integrates with Microsoft Entra ID for SSO and directory synchronization. Attackers leveraged compromised or leaked application credentials (client_id + client_secret pairs) from Foxit's Entra ID app registrations to request OAuth tokens from Microsoft Entra ID across multiple customer tenants. Security firm Huntress reported observing **400 authentication attempts with 237 successful logins** across its monitored fleet, with a single IP address (149.88.98[.]71) producing **591 sign-ins across 100 tenants in just 16 minutes** on December 31, 2026. The attack used a distinctive two-pass approach: first validating stolen secrets via Microsoft Graph token requests, then pivoting to request tokens for high-value Azure resources including Key Vault, Azure Resource Manager, Storage, Cognitive Services, Machine Learning, and Exchange Online. Foxit has released an emergency hotfix but warns it does not revoke existing credentials; affected customers must manually rotate secrets.

## Background: Foxit Admin Console

Foxit Admin Console is a cloud-based management platform for enterprise Foxit PDF Editor deployments. It integrates with Microsoft Entra ID (formerly Azure AD) to provide Single Sign-On (SSO) and directory synchronization for customer organizations. This integration requires customers to create an Entra ID enterprise application registration with a client_id and client_secret, granting Foxit's application permissions to read directory data and manage user provisioning. Each customer tenant's app registration represents a trust relationship between the customer's Entra ID tenant and Foxit's cloud service.

The vulnerability exploited in this campaign was described by Foxit as a "cross-tenant authorization vulnerability" that allowed attackers to access customer integration settings and credentials stored within the Admin Console. This means the compromise was not of individual customer tenants directly, but of Foxit's centralized management plane, which held or could derive the application secrets for multiple customer tenants.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-11-24 | First sign of unauthorized activity linked to the incident (per Foxit advisory) |
| 2026-12-29, 21:52 UTC (2:52 PM PT) | Unusual activity detected in the Foxit Admin Console |
| 2026-12-31, 07:18-07:26 UTC | **Pass 1:** Attacker tests stolen client secrets — one Microsoft Graph token request per tenant to validate credential viability |
| 2026-12-31, 07:27-07:34 UTC | **Pass 2:** For tenants with valid secrets, attacker requests tokens for Azure RM, Key Vault, Storage, Cognitive Services, ML, and Exchange Online |
| 2026-12-31 | Foxit blocks known attack IPs and begins customer notification |
| 2027-01-01 | Foxit publicly confirms the breach; Huntress publishes observations; The Hacker News reports |

## Root Cause: Cross-Tenant Authorization Vulnerability in Foxit Admin Console

The root cause is a vulnerability in Foxit Admin Console's multi-tenant architecture that allowed an attacker to access customer integration settings and credentials. This gave the attacker access to Entra ID application secrets (client_id + client_secret) for multiple customer tenants. With these credentials, the attacker could authenticate as the Foxit application in each customer's Entra ID tenant and request OAuth tokens for any resource the application had permissions to access.

The attack is a classic supply-chain credential compromise: the third-party vendor (Foxit) held delegated credentials for its customers' cloud environments, and a vulnerability in the vendor's platform exposed those credentials to an attacker. The scope of impact depends on the permissions each customer granted to the Foxit app registration — any API permissions and Azure RBAC roles assigned to the application were accessible to the attacker.

## Technical Analysis of the Malicious Payload

### 1. Credential Harvesting via Admin Console Vulnerability

The attacker exploited the cross-tenant authorization flaw in Foxit Admin Console to extract application credentials (client_id and client_secret) for customer Entra ID app registrations. The exact exploitation mechanism has not been publicly detailed by Foxit.

### 2. Two-Pass Token Acquisition (Automated)

The attack was fully automated, using the `python-requests/2.34.2` library from IP `149.88.98[.]71`:

**Pass 1 — Credential Validation (07:18-07:26 UTC):**
The attacker issued one OAuth token request per tenant to the Microsoft Graph API (`https://graph.microsoft.com`), using the standard OAuth2 client_credentials flow against each tenant's Entra ID token endpoint:
```
POST https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token
Content-Type: application/x-www-form-urlencoded

client_id={stolen_client_id}&client_secret={stolen_client_secret}&scope=https://graph.microsoft.com/.default&grant_type=client_credentials
```
This pass served as a rapid validation step — a successful token response confirmed the secret was still valid.

**Pass 2 — Resource Enumeration (07:27-07:34 UTC):**
For each tenant where the secret was confirmed valid, the attacker requested tokens for six additional Azure/Microsoft resource scopes:
- **Azure Resource Manager** (`https://management.azure.com`) — VM, network, and resource management
- **Azure Key Vault** (`https://vault.azure.net`) — secrets, keys, and certificates
- **Azure Storage** (`https://storage.azure.com`) — blob, file, and queue storage
- **Azure Cognitive Services** (`https://cognitiveservices.azure.com`) — AI/ML inference APIs
- **Azure Machine Learning** (`https://ml.azure.com`) — ML workspace and model access
- **Exchange Online** (`https://outlook.office365.com`) — mailbox and calendar access

### 3. Attack Infrastructure

The attack originated from a single IP address, and the automation was rapid and methodical — 591 sign-ins across 100 tenants in 16 minutes indicates approximately 37 sign-ins per minute, consistent with a scripted attack cycling through tenants and resource scopes.

### 4. Anti-Forensics / Evasion Techniques

The attack used legitimate OAuth client_credentials flow, which is the standard mechanism for service principal authentication. The only distinguishing characteristics are the anomalous User-Agent string (python-requests rather than the expected Foxit application stack), the single-source IP, and the rapid multi-scope token requests. No attempt was made to vary User-Agent or source IP, suggesting the attacker prioritized speed over stealth.

## Indicators of Compromise (IOCs)

### Network

| Type | Value | Context |
|------|-------|---------|
| IPv4 | 149.88.98[.]71 | Primary attack source IP — all 591 sign-ins originated from this address |
| User-Agent | python-requests/2.34.2 | HTTP client used for automated OAuth token requests |
| Endpoint | login[.]microsoftonline[.]com | Microsoft Entra ID OAuth token endpoint (legitimate infrastructure, not blockable) |

### Behavioral

| Indicator | Description |
|-----------|-------------|
| Rapid cross-tenant sign-ins | 591 sign-ins across 100 tenants in 16 minutes from a single IP |
| Two-pass token pattern | Graph token request followed by multi-scope resource token requests per tenant |
| Service principal OAuth flow | client_credentials grant from non-standard User-Agent |
| Multi-resource scope requests | Token requests for Graph, ARM, Key Vault, Storage, Cognitive Services, ML, and Exchange Online in rapid succession |

### Application

| Indicator | Description |
|-----------|-------------|
| Foxit Admin Console app registration | Check Entra ID enterprise applications for Foxit-associated app registrations with compromised secrets |
| Non-standard token issuance | Tokens issued to the Foxit app registration but not from Foxit infrastructure |

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1078.004 | Valid Accounts: Cloud Accounts | Attacker authenticates using stolen application credentials (client_id + client_secret) to Entra ID as a legitimate service principal |
| T1528 | Steal Application Access Token | OAuth tokens requested for Graph, ARM, Key Vault, Storage, Cognitive Services, ML, and Exchange Online using compromised app credentials |
| T1087.004 | Account Discovery: Cloud Account | Microsoft Graph token requests used to validate credentials and potentially enumerate directory objects |
| T1538 | Cloud Service Dashboard | Foxit Admin Console (cloud management platform) exploited to access customer integration settings and credentials |

## Impact Assessment

**Severity: HIGH**

The impact is significant across multiple dimensions:

- **Breadth:** 100+ tenants confirmed affected, with 237 successful logins observed by Huntress alone; the total number of affected Foxit Admin Console customers is still under investigation.
- **Depth:** Tokens were requested for highly sensitive resources (Key Vault for secrets/certificates, Exchange Online for email, Azure RM for infrastructure control). The actual data accessed depends on what permissions each customer granted to the Foxit app registration.
- **Supply-chain risk:** This is a vendor-to-customer credential compromise — customers who followed Foxit's standard integration instructions created the vulnerable app registrations.
- **Persistence risk:** The emergency hotfix does not revoke existing credentials. Until customers manually rotate their app secrets, the attacker may retain access.
- **Lateral movement potential:** Tokens for Azure RM and Key Vault could enable access to additional secrets, certificates, and infrastructure within affected tenants.

## Detection & Remediation

### Immediate Detection

1. **Query Entra ID sign-in logs** for sign-ins from IP `149.88.98.71` targeting Foxit-associated enterprise application registrations.
2. **Search for `python-requests/` User-Agent** in Entra ID sign-in logs for service principal authentications — this is atypical for legitimate Foxit application traffic.
3. **Review token issuance** for the Foxit app registration: look for tokens issued for Azure RM, Key Vault, Storage, Cognitive Services, ML, or Exchange Online that were not expected.

### Remediation

1. **Revoke the client secret** on the Entra ID app registration created for Foxit SSO and directory synchronization. Also revoke any older/unused Foxit secrets.
2. **Pause directory sync** — do not create a new secret until Foxit provides updated guidance.
3. **Review app permissions** — audit the Entra ID application's API permissions, admin consent grants, directory roles, and Azure RBAC role assignments.
4. **Audit logs** — review Entra ID audit logs, Microsoft Graph activity logs for December 31, 2026, and the Azure Activity Log if the application holds any Azure roles.
5. **Preserve evidence** — export and preserve audit and sign-in logs before retention periods expire.
6. **Note:** Deleting the client secret stops directory sync but does NOT stop SSO sign-in. To disable SSO, the enterprise application itself must be disabled.

### Long-Term Hardening

- Apply the principle of least privilege to third-party app registrations — grant only the minimum API permissions required.
- Enable Entra ID Conditional Access policies for service principal sign-ins (currently in preview) to restrict sign-in by IP, risk level, or workload identity.
- Monitor for anomalous service principal token requests using Microsoft Sentinel or equivalent SIEM.
- Implement secret rotation policies and avoid long-lived client secrets — prefer certificate-based authentication or workload identity federation where possible.

## Detection Rules

### Sigma: Foxit Admin Console Breach - Known Attacker IP in Entra ID Sign-In
Detects sign-in activity from IP 149.88.98[.]71, the primary attack infrastructure observed in the Foxit cross-tenant campaign. IOC-specific; effective only for this campaign IP.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk exit 0, log_scale exit 0. sigma check not run (MITRE ATT&CK data unreachable from validation host — network issue, not rule issue). Splunk output: IpAddress="149.88.98.71". IOC-specific rule, high confidence but limited shelf life — attacker may rotate IP. -->
```yaml
title: Foxit Admin Console Breach - Known Attacker IP in Entra ID Sign-In
id: d5d78614-43a8-459d-9f12-9465b4c90b19
status: experimental
description: >
    Detects sign-in activity from IP 149.88.98.71, the primary attack infrastructure
    used in the Foxit Admin Console cross-tenant authentication abuse campaign
    (Dec 2026). Huntress observed 591 sign-ins from this IP across 100 tenants in
    16 minutes using compromised Foxit application credentials.
references:
    - https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html
author: Actioner
date: 2027/01/01
tags:
    - attack.t1078.004
    - attack.t1528
logsource:
    product: azure
    service: signinlogs
detection:
    selection:
        IpAddress: '149.88.98.71'
    condition: selection
falsepositives:
    - Legitimate traffic from this IP after campaign infrastructure is decommissioned or reassigned
level: high
```

### Sigma: Suspicious python-requests User-Agent in Entra ID OAuth Sign-In
Detects Entra ID sign-ins using a python-requests User-Agent string, atypical for legitimate application OAuth flows. Broader behavioral rule; tune for environments with legitimate python-requests automation.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma convert splunk exit 0, log_scale exit 0. sigma check not run (MITRE ATT&CK data unreachable — network issue). Splunk output: UserAgent="python-requests/*". Medium confidence: python-requests is common in automation; FP rate depends on environment. Best paired with IP or scope filters. -->
```yaml
title: Suspicious python-requests User-Agent in Entra ID OAuth Sign-In
id: 093db25d-688e-467b-abed-925447961ed8
status: experimental
description: >
    Detects Entra ID sign-ins using a python-requests user agent string, as
    observed in the Foxit Admin Console cross-tenant auth abuse campaign where
    the attacker used python-requests/2.34.2 to automate OAuth token requests
    across 100 tenants. While python-requests is used by legitimate automation,
    it is atypical in interactive or application OAuth sign-in flows and warrants
    investigation when seen against enterprise app registrations.
references:
    - https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html
author: Actioner
date: 2027/01/01
tags:
    - attack.t1078.004
    - attack.t1528
logsource:
    product: azure
    service: signinlogs
detection:
    selection:
        UserAgent|startswith: 'python-requests/'
    condition: selection
falsepositives:
    - Automated CI/CD pipelines or monitoring tools using python-requests for legitimate OAuth token acquisition
    - Internal scripts performing directory sync or provisioning via service principal authentication
level: medium
```

### Sigma: Foxit Cross-Tenant Auth Abuse - Multi-Resource OAuth Token Requests
Detects Entra ID sign-ins with a python-requests User-Agent targeting high-value Azure resource scopes observed in the campaign's second pass. Combines behavioral and IOC elements for higher fidelity.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk exit 0, log_scale exit 0. sigma check not run (MITRE ATT&CK data unreachable — network issue). Splunk output: (ResourceDisplayName IN ("Azure Key Vault", "Windows Azure Service Management API", "Azure Storage", "Azure Cognitive Services", "Azure Machine Learning", "Office 365 Exchange Online")) UserAgent="python-requests/*". Removed |exists modifier that caused LogScale error; replaced with direct field matching. High confidence: combination of python-requests UA + sensitive resource scopes is highly unusual. -->
```yaml
title: Foxit Cross-Tenant Auth Abuse - Multi-Resource OAuth Token Requests
id: 943df771-6bf3-43f1-b1b0-c6331de7da10
status: experimental
description: >
    Detects Entra ID service principal sign-ins targeting high-value Azure resource
    scopes (Key Vault, Azure Resource Manager, Exchange Online) that were observed
    in the second pass of the Foxit Admin Console cross-tenant auth abuse campaign.
    After confirming stolen client secrets worked via Microsoft Graph, attackers
    requested tokens for Azure RM, Key Vault, Storage, Cognitive Services, ML,
    and Exchange Online.
references:
    - https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html
author: Actioner
date: 2027/01/01
tags:
    - attack.t1078.004
    - attack.t1528
logsource:
    product: azure
    service: signinlogs
detection:
    selection_resources:
        ResourceDisplayName:
            - 'Azure Key Vault'
            - 'Windows Azure Service Management API'
            - 'Azure Storage'
            - 'Azure Cognitive Services'
            - 'Azure Machine Learning'
            - 'Office 365 Exchange Online'
    selection_ua:
        UserAgent|startswith: 'python-requests/'
    condition: selection_resources and selection_ua
falsepositives:
    - Legitimate service principals using python-requests to access these Azure resources
level: high
```

### Suricata: Foxit Cross-Tenant Auth Abuse - Known Attacker IP (Outbound)
Alerts on any outbound traffic to the known attacker IP 149.88.98[.]71. IOC-specific; limited shelf life.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T exit 0. Rule uses ip protocol for any-port matching. Simple IP-based IOC rule, high confidence for retrospective hunt but attacker may rotate infrastructure. -->
```
alert ip $HOME_NET any -> 149.88.98.71 any (msg:"Actioner - Foxit Cross-Tenant Auth Abuse - Known Attacker IP (Outbound)"; flow:to_server; sid:2200001; rev:1; classtype:trojan-activity; reference:url,thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html; metadata: author Actioner, created_at 2027_01_01;)
```

### Suricata: Foxit Cross-Tenant Auth Abuse - python-requests UA to Microsoft OAuth
Alerts on HTTP traffic with the python-requests/2.34.2 User-Agent targeting Microsoft OAuth endpoints. Requires TLS inspection to see HTTP layer on HTTPS traffic.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: suricata -T exit 0. Requires TLS inspection / SSL decryption to see HTTP headers on HTTPS traffic to login.microsoftonline.com. Without TLS inspection, this rule will not fire. Medium confidence: useful in environments with TLS inspection; python-requests/2.34.2 is specific but could appear in legitimate automation. -->
```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Actioner - Foxit Cross-Tenant Auth Abuse - python-requests UA to Microsoft OAuth"; flow:established,to_server; http.user_agent; content:"python-requests/2.34.2"; http.host; content:"login.microsoftonline.com"; sid:2200002; rev:1; classtype:trojan-activity; reference:url,thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html; metadata: author Actioner, created_at 2027_01_01;)
```

### Snort: Foxit Cross-Tenant Auth Abuse - Known Attacker IP (Outbound)
Alerts on outbound traffic to the known attacker IP. IOC-specific; limited shelf life.
**Status:** ⚠️ uncompiled (structural check only — Snort not installed)
<!-- audit: structural review only; snort not installed on validation host. Rule uses standard Snort 3 syntax with ip protocol. -->
```
alert ip $HOME_NET any -> 149.88.98.71 any (msg:"Actioner - Foxit Cross-Tenant Auth Abuse - Known Attacker IP (Outbound)"; flow:to_server; sid:2100001; rev:1; classtype:trojan-activity; reference:url,thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html;)
```

### Snort: Foxit Cross-Tenant Auth Abuse - python-requests UA to Microsoft OAuth
Alerts on HTTP traffic with the campaign-specific User-Agent to Microsoft OAuth endpoints. Requires TLS inspection.
**Status:** ⚠️ uncompiled (structural check only — Snort not installed)
<!-- audit: structural review only; snort not installed on validation host. Uses Snort underscore sticky buffers (http_uri, etc.). Requires TLS inspection for HTTPS traffic. -->
```
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Actioner - Foxit Cross-Tenant Auth Abuse - python-requests UA to Microsoft OAuth"; flow:established,to_server; content:"python-requests/2.34.2"; http_header; content:"login.microsoftonline.com"; http_header; sid:2100002; rev:1; classtype:trojan-activity; reference:url,thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html;)
```

## Lessons Learned

This incident highlights the risks of third-party SaaS platforms holding delegated credentials for customer cloud environments. When a vendor like Foxit stores Entra ID client secrets for hundreds of customers in a centralized management plane, a single vulnerability in that platform becomes a supply-chain compromise affecting all integrated tenants simultaneously. The attacker's speed — 100 tenants in 16 minutes — demonstrates that automated exploitation of centralized credential stores can outpace manual incident response.

Organizations should treat third-party app registrations in Entra ID with the same rigor as privileged service accounts: minimize permissions, enforce secret rotation, monitor for anomalous sign-in patterns, and maintain the ability to rapidly revoke credentials. The emerging Entra ID Conditional Access for workload identities (service principals) should be evaluated as a control to restrict where and how service principals can authenticate.

## Sources

- [The Hacker News — Foxit Confirms Admin Console Breach, Urges Microsoft Entra Users to Revoke App Secrets](https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html) — primary reporting by Ravie Lakshmanan (Jan 1, 2027)
- [Huntress observations](https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html) — sign-in metrics (591 sign-ins, 100 tenants, 16 minutes) cited via The Hacker News reporting
- [Foxit advisory](https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html) — vendor disclosure confirming cross-tenant authorization vulnerability and emergency hotfix

---
*Report generated by Actioner*
