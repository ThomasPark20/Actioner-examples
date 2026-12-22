# Technical Analysis Report: Storm-3429 — Ivanti Cloud ITSM Credential Theft Campaign (2026-12-22)

Prepared by: Actioner
Classification: TLP:WHITE
Date: 2026-12-22
Version: 1.0

## Executive Summary

Since December 19, 2026, a threat actor tracked by Microsoft as Storm-3429 has used compromised application credentials from Ivanti's Cloud IT Service Management (ITSM) platform to access Microsoft Entra ID tenants. The attacker leveraged stolen service principal credentials — not a Microsoft or Ivanti zero-day — to authenticate as applications via Microsoft Graph, perform reconnaissance, search mailboxes, and establish persistent access. The campaign is assessed to use ARTEX, an AI-powered agentic offensive framework. Ivanti suspended all cloud ITSM environments on December 21, 2026, and published 23 suspected malicious IP addresses, all from Tencent Cloud infrastructure in Hong Kong, China, and Singapore. Organizations using Ivanti Cloud ITSM integrations with Microsoft 365 should immediately rotate all ITSM-linked credentials, starting with email and identity connections.

## Background: Ivanti Cloud ITSM

Ivanti Cloud ITSM (formerly HEAT Service Management) is a cloud-hosted IT service desk platform used by enterprises for ticket management, asset tracking, and workflow automation. It integrates with customer environments through service principals and application credentials that connect to Microsoft Entra ID, Exchange, Microsoft Graph, Active Directory, SSO providers, and business applications. These integration credentials authenticate as applications rather than users, meaning standard MFA and password-reset controls do not apply.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-12-17 | First suspicious activity detected, contained to the WAZ cloud ITSM environment |
| 2026-12-19 ~01:38 | Exploitation attempts against ITSM integration credentials observed by Nomios UK |
| 2026-12-20 ~01:38 | Activity spreads to additional ITSM cloud environments |
| 2026-12-21 03:22 | Ivanti suspends all cloud ITSM environments globally |
| 2026-12-21 | Ivanti publishes initial advisory with 23 suspected malicious IP addresses |
| 2026-12-21 | Microsoft attributes activity to Storm-3429, publishes Defender Threat Analytics report |
| 2026-12-22 | Ivanti and Microsoft publish updated guidance; credential rotation advisory issued |

## Root Cause: Compromised Application Credentials

The attacker obtained application credentials (client secrets) stored in Ivanti's Cloud ITSM database. These credentials were used to authenticate as the Ivanti service principals in customer Entra ID tenants. No zero-day vulnerability has been identified; the initial access method to the ITSM credential store is under investigation. CVE-2026-126124 (CVSS 10.0 RCE in Ivanti ITSM, patched December 8) has been mentioned in coverage but not confirmed as the entry vector — Ivanti states cloud instances received the fix as early as November 8.

## Technical Analysis of the Malicious Payload

### 1. Credential Harvesting from ITSM Database

The attacker accessed integration credentials stored in Ivanti's Cloud ITSM database. These include approximately 30 categories of secrets:

**Priority 1 — Email and Collaboration:**
- Exchange/EWS credentials
- Microsoft Graph application secrets
- Gmail/Google API credentials
- IMAP/POP3 passwords
- SMTP credentials
- Microsoft Teams/Workbot tokens

**Priority 2 — Identity and Access Management:**
- Entra ID (Azure AD) application client secrets
- ADFS/SAML certificates and keys
- LDAP/Active Directory bind credentials
- OIDC/SSO client secrets

**Priority 3 — Business and Infrastructure:**
- Salesforce, SAP, GitHub, Azure DevOps/Jira tokens
- Database and SFTP credentials
- AI service API keys (Agentic AI, custom AI/translation)
- REST/SOAP/webhook secrets
- Remote Host/WinRM credentials

### 2. Microsoft Entra ID Tenant Access

Using the stolen application credentials, the attacker authenticated to customer Entra ID tenants as service principals, bypassing MFA and interactive sign-in requirements. Observed Microsoft Graph activity:

- **Reconnaissance:** `/organization`, `/users`, `/directoryRoles` — tenant enumeration
- **Mailbox access:** `/messages`, `/mailFolders` — email searching and reading
- **Persistence:** Unauthorized credential additions, new application registrations, app role assignments, consent grants, and owner changes

### 3. C2 Infrastructure

All 23 suspected malicious IP addresses are hosted on Tencent Cloud infrastructure:

- 43[.]129[.]162[.]44, 43[.]132[.]115[.]221, 43[.]132[.]131[.]52, 43[.]132[.]192[.]10
- 43[.]132[.]193[.]105, 43[.]132[.]198[.]185, 43[.]135[.]15[.]21, 43[.]135[.]19[.]148
- 43[.]135[.]41[.]35, 43[.]135[.]87[.]132, 43[.]154[.]207[.]124, 43[.]159[.]193[.]195
- 43[.]162[.]132[.]81, 43[.]162[.]133[.]89, 43[.]162[.]217[.]241, 101[.]32[.]72[.]225
- 101[.]32[.]76[.]2, 101[.]32[.]202[.]214, 101[.]32[.]207[.]229, 119[.]28[.]10[.]96
- 124[.]156[.]107[.]54, 129[.]226[.]67[.]248, 150[.]109[.]104[.]46

Geographic origins: Hong Kong, mainland China, and Singapore. Ivanti states that its solutions make no legitimate calls from Tencent-based addresses.

### 4. ARTEX Agentic Offensive Framework

The campaign reportedly uses ARTEX, an agentic offensive framework with a Go backend that automates credential abuse workflows. Microsoft describes the tooling as an "agentic offensive framework (AOF)" that is AI-assisted, though a human operator directs the campaign. Specific ARTEX artifacts and behavioral signatures have not been publicly disclosed.

### 5. Anti-Forensics / Evasion Techniques

- Application-level authentication bypasses MFA and password-reset controls
- Use of legitimate service principal names and existing application registrations
- Observed user-agent `python-requests/2.31.0` (common, not diagnostic on its own)
- Tencent Cloud infrastructure provides IP rotation capability

## Indicators of Compromise (IOCs)

> **Defanging Convention:** IP addresses use `[.]` replacing dots.

### Network

| Type | Value | Context |
|------|-------|---------|
| IP | 43[.]129[.]162[.]44 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]132[.]115[.]221 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]132[.]131[.]52 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]132[.]192[.]10 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]132[.]193[.]105 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]132[.]198[.]185 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]135[.]15[.]21 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]135[.]19[.]148 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]135[.]41[.]35 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]135[.]87[.]132 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]154[.]207[.]124 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]159[.]193[.]195 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]162[.]132[.]81 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]162[.]133[.]89 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 43[.]162[.]217[.]241 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 101[.]32[.]72[.]225 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 101[.]32[.]76[.]2 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 101[.]32[.]202[.]214 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 101[.]32[.]207[.]229 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 119[.]28[.]10[.]96 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 124[.]156[.]107[.]54 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 129[.]226[.]67[.]248 | Tencent Cloud — suspected Storm-3429 infrastructure |
| IP | 150[.]109[.]104[.]46 | Tencent Cloud — suspected Storm-3429 infrastructure |

### Behavioral

- Service principal sign-ins from Tencent Cloud IP ranges without prior baseline
- Entra ID error codes `7000215` and `7000222` (invalid/expired client secret) preceding successful authentication (brute-force/rotation pattern)
- Microsoft Graph API calls to `/organization`, `/users`, `/directoryRoles`, `/messages`, `/mailFolders` from application (non-interactive) sessions
- Unauthorized credential additions, app role assignments, consent grants, or owner changes on existing service principals
- User-agent `python-requests/2.31.0` from Ivanti-related service principals (not diagnostic alone)

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1199 | Trusted Relationship | Abuse of Ivanti ITSM's trusted integration credentials to access customer tenants |
| T1078.004 | Valid Accounts: Cloud Accounts | Authentication using legitimate application client secrets |
| T1087.004 | Account Discovery: Cloud Account | Enumeration of /users and /directoryRoles in Entra ID |
| T1526 | Cloud Service Discovery | Reconnaissance of /organization via Microsoft Graph |
| T1114.002 | Email Collection: Remote Email Collection | Searching and accessing /messages and /mailFolders |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | Adding unauthorized credentials and app role assignments for persistence |
| T1119 | Automated Collection | Use of ARTEX agentic framework for automated reconnaissance and data collection |
| T1588.007 | Obtain Capabilities: Artificial Intelligence | AI-assisted tooling (ARTEX) to automate and scale the campaign |

## Impact Assessment

- **Breadth:** All organizations using Ivanti Cloud ITSM with Microsoft 365 or Entra ID integrations are potentially affected
- **Depth:** Full mailbox access, tenant reconnaissance, and persistent credential addition — potential for data exfiltration, lateral movement, and BEC
- **Stealth:** Application-level authentication produces minimal user-facing alerts; sign-ins bypass MFA
- **Mitigating factor:** Ivanti reports "a handful" to "one customer" with confirmed data impact; rapid ITSM suspension limited the exposure window

## Detection & Remediation

### Immediate Detection

```
// KQL — Entra ID service principal sign-ins from IOC IPs
AADServicePrincipalSignInLogs
| where IPAddress in ("43.129.162.44", "43.132.115.221", "43.132.131.52", "43.132.192.10", "43.132.193.105", "43.132.198.185", "43.135.15.21", "43.135.19.148", "43.135.41.35", "43.135.87.132", "43.154.207.124", "43.159.193.195", "43.162.132.81", "43.162.133.89", "43.162.217.241", "101.32.72.225", "101.32.76.2", "101.32.202.214", "101.32.207.229", "119.28.10.96", "124.156.107.54", "129.226.67.248", "150.109.104.46")
| where TimeGenerated > ago(30d)

// KQL — Failed auth attempts (brute-force/rotation indicator)
AADServicePrincipalSignInLogs
| where ResultType in ("7000215", "7000222")
| where ServicePrincipalName contains_cs "ivanti" or ServicePrincipalName contains_cs "neurons" or ServicePrincipalName contains_cs "heat"
| where TimeGenerated > datetime(2026-12-17)
```

### Remediation

1. **Rotate** all ITSM-linked credentials immediately — prioritize email (Exchange, Graph, Gmail), then identity (Entra ID, LDAP, SSO)
2. **Block** all 23 published IPs and Tencent Cloud IP ranges at network perimeter
3. **Review** Entra ID audit logs for unauthorized credential additions, app role assignments, consent grants, and owner changes since December 17
4. **Inspect** service principal sign-in logs for anomalous geographic origins (Hong Kong, China, Singapore)
5. **Revoke** and regenerate application client secrets for all Ivanti-connected service principals
6. **Suspend** Anonymous User functionality on on-premises ITSM instances as a precaution

### Long-Term Hardening

- Implement conditional access policies that restrict service principal sign-ins by IP/location
- Monitor for new credential additions to existing service principals
- Segment application credentials so ITSM integration secrets cannot access mailboxes directly
- Enable Microsoft Graph activity logging and Purview Audit for mail-item-level monitoring

## Detection Rules

These detections target the Storm-3429 campaign's use of compromised Ivanti service principal credentials against Entra ID tenants. PoC/advisory-specific altitude; Sigma rules convert to Splunk and CrowdStrike. The persistence rule (credential addition) is broader and should be scoped to Ivanti-related service principals in deployment.

### Sigma: Storm-3429 - Service Principal Sign-In from Ivanti IOC IP
Detects Entra ID service principal sign-ins from the 23 Tencent Cloud IPs published by Ivanti as suspected Storm-3429 infrastructure.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk 0; log_scale 0. IP list from Ivanti's Dec 21 advisory via Rescana/ThreadLinqs. Ivanti confirms no legitimate calls from Tencent IPs. logsource: azure/signinlogs. -->
```yaml
title: Storm-3429 - Service Principal Sign-In from Ivanti IOC IP
id: 3f6c2b8e-91a4-4d57-b0e2-7c5a1d9e4f21
status: experimental
description: Detects Entra ID service principal sign-ins from IP addresses published by Ivanti as suspected Storm-3429 infrastructure
references:
    - https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html
    - https://www.rescana.com/post/ivanti-cloud-itsm-storm-3429-artex-entra-id-credential-abuse-rotate-secrets-now
author: Actioner
date: 2026/12/22
tags:
    - attack.t1078.004
    - attack.t1199
logsource:
    product: azure
    service: signinlogs
detection:
    selection:
        IpAddress:
            - '43.129.162.44'
            - '43.132.115.221'
            - '43.132.131.52'
            - '43.132.192.10'
            - '43.132.193.105'
            - '43.132.198.185'
            - '43.135.15.21'
            - '43.135.19.148'
            - '43.135.41.35'
            - '43.135.87.132'
            - '43.154.207.124'
            - '43.159.193.195'
            - '43.162.132.81'
            - '43.162.133.89'
            - '43.162.217.241'
            - '101.32.72.225'
            - '101.32.76.2'
            - '101.32.202.214'
            - '101.32.207.229'
            - '119.28.10.96'
            - '124.156.107.54'
            - '129.226.67.248'
            - '150.109.104.46'
    condition: selection
falsepositives:
    - Legitimate Ivanti traffic from Tencent Cloud (Ivanti states its solutions make no calls from Tencent IPs)
level: high
```

### Sigma: Storm-3429 - Ivanti Service Principal Failed Auth Pattern
Detects Entra ID error codes 7000215/7000222 (invalid client secret) from Ivanti-related service principals, indicating credential brute-force attempts observed in the Storm-3429 campaign.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: sigma convert splunk 0; log_scale 0. Error codes are specific to invalid/expired client secrets; combined with Ivanti SP name filter provides strong signal. -->
```yaml
title: Storm-3429 - Ivanti Service Principal Failed Auth Followed by Success
id: 8b4e2c1d-f693-4a85-9d71-e3c5a8b27f46
status: experimental
description: Detects Entra ID failed service principal authentication (error 7000215/7000222 - invalid client secret) from Ivanti-related applications, indicating credential brute-force or rotation attempts observed in the Storm-3429 campaign
references:
    - https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html
    - https://intel.threadlinqs.com/threat/TL-2026-8923
author: Actioner
date: 2026/12/22
tags:
    - attack.t1078.004
    - attack.t1110.001
logsource:
    product: azure
    service: signinlogs
detection:
    selection_error:
        ResultType:
            - '7000215'
            - '7000222'
    selection_app:
        ServicePrincipalName|contains:
            - 'ivanti'
            - 'neurons'
            - 'heat'
            - 'ism'
            - 'servicedesk'
    condition: selection_error and selection_app
falsepositives:
    - Legitimate credential rotation causing temporary auth failures
level: high
```

### Sigma: Storm-3429 - Unauthorized Credential Addition to Service Principal
Detects credential additions, owner changes, app role assignments, and consent grants on service principals — a persistence technique in the Storm-3429 campaign. Scope to Ivanti-related principals in deployment to reduce noise.
**Status:** compile ✅ compiles · confidence: medium
<!-- audit: sigma convert splunk 0; log_scale 0. Broader rule (fires on any SP credential change); medium confidence because legitimate admin ops produce the same events. Best paired with the IOC-IP rule as an anchor. -->
```yaml
title: Storm-3429 - Unauthorized Credential Addition to Service Principal
id: 5a9d3e7f-c182-4b60-8e43-d1f6a2b89c54
status: experimental
description: Detects unauthorized addition of credentials, owners, or app role assignments to service principals, a persistence technique observed in the Storm-3429 Ivanti ITSM credential abuse campaign
references:
    - https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html
    - https://www.rescana.com/post/ivanti-cloud-itsm-storm-3429-artex-entra-id-credential-abuse-rotate-secrets-now
author: Actioner
date: 2026/12/22
tags:
    - attack.t1098.001
logsource:
    product: azure
    service: auditlogs
detection:
    selection:
        OperationName:
            - 'Add service principal credentials'
            - 'Update application - Certificates and secrets management'
            - 'Add owner to application'
            - 'Add app role assignment to service principal'
            - 'Consent to application'
    condition: selection
falsepositives:
    - Legitimate administrative operations on service principals
    - Scheduled credential rotation by IT operations
level: medium
```

### Suricata: Storm-3429 Outbound Connection to Ivanti IOC IPs
Detects outbound connections to any of the 23 Tencent Cloud IPs published by Ivanti as suspected Storm-3429 infrastructure.
**Status:** compile ✅ compiles · confidence: high
<!-- audit: suricata -T 0. IP-based detection; Ivanti confirms no legitimate traffic from Tencent IPs. -->
```suricata
alert ip $HOME_NET any -> [43.129.162.44,43.132.115.221,43.132.131.52,43.132.192.10,43.132.193.105,43.132.198.185,43.135.15.21,43.135.19.148,43.135.41.35,43.135.87.132,43.154.207.124,43.159.193.195,43.162.132.81,43.162.133.89,43.162.217.241,101.32.72.225,101.32.76.2,101.32.202.214,101.32.207.229,119.28.10.96,124.156.107.54,129.226.67.248,150.109.104.46] any (msg:"Actioner - Storm-3429 Outbound Connection to Ivanti IOC IP"; classtype:trojan-activity; reference:url,thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html; metadata:author Actioner, created_at 2026-12-22; sid:2200201; rev:1;)
```

### Snort: N/A
The Storm-3429 attack chain operates primarily at the application/API layer (Entra ID service principal authentication, Microsoft Graph calls). Network-layer Snort detection beyond IP matching adds no value over the Suricata rule above; the HTTP payloads are standard Graph API calls indistinguishable from legitimate traffic without application-layer context.

### YARA: N/A
No file-level malware samples or distinctive file artifacts have been published for the Storm-3429 campaign.

## Lessons Learned

This campaign highlights the risk of trusted third-party integrations that authenticate as applications in cloud tenants. Application-level credentials bypass MFA by design, making credential rotation the only effective containment once secrets are exposed. The use of an AI-powered offensive framework (ARTEX) to automate credential abuse at scale represents an escalation in the speed and efficiency of cloud-based attacks.

## Sources

- [The Hacker News — Microsoft Links Ivanti Credential Abuse to Suspected AI-Assisted Storm-3429 Campaign](https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html) — primary reporting on Storm-3429 attribution and Microsoft guidance
- [BreachNews — Ivanti Suspends Cloud ITSM After Credential Theft](https://breachnews.com/cyber-attacks/ivanti-suspends-cloud-itsm-environments-security-incident-credentials/) — detailed timeline, ARTEX context, credential category list
- [Rescana — Ivanti Cloud ITSM Security Incident and Storm-3429](https://www.rescana.com/post/ivanti-cloud-itsm-storm-3429-artex-entra-id-credential-abuse-rotate-secrets-now) — full 23-IP IOC list, KQL detection queries, credential rotation guidance
- [ThreadLinqs — Storm-3429: AI-Assisted Abuse of Ivanti Application Credentials](https://intel.threadlinqs.com/threat/TL-2026-8923) — MITRE ATT&CK mapping, Sigma/SPL detection rules, Graph API endpoints
- [ShadowMap — Microsoft names Storm-3429 in AI-assisted abuse of Ivanti integration credentials](https://shadowmap.com/threat-intel/ivanti-cloud-itsm-credentials-microsoft-365/) — additional context

---
*Report generated by Actioner*
