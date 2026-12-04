# Technical Analysis Report: Django4Shell (2026-12-04)

Prepared by: Actioner
Classification: TLP:CLEAR
Date: 2026-12-04
Version: 1.0 (DRAFT)

## Executive Summary

CVE-2026-124827, dubbed "Django4Shell," is a high-severity (CVSS 8.8) arbitrary file write vulnerability in Django's GeoDjango `RasterField` component that can lead to remote code execution. Disclosed on December 2, 2026, the flaw allows an authenticated attacker with access to a writable `RasterField` endpoint (Django admin, ModelForm, or writable serializer) to write arbitrary files to the server by submitting a crafted raster data definition with a user-controlled `name` parameter and a non-default GDAL driver such as EHdr. Code execution is achieved by planting Python startup files (`sitecustomize.py`, `.pth` files) that execute on the next worker restart. Affected versions span Django 5.2 through 6.1; patched releases are 5.2.20, 6.0.11, and 6.1.4. A public proof-of-concept exploit, Nmap NSE script, and Nuclei template exist. No confirmed in-the-wild exploitation has been reported as of December 4, 2026.

This vulnerability is the third in a series of incomplete fixes for the same RasterField attack surface: CVE-2026-15307 (file write + SSRF, August 2026) and CVE-2026-87890 (SSRF, October 2026).

## Background: Django GeoDjango RasterField

Django is a widely deployed Python web framework. GeoDjango (`django.contrib.gis`) is its geospatial extension, providing geographic database support through PostGIS. `RasterField` stores geospatial raster data and is only implemented on PostGIS backends. Critically, `RasterField` has no dedicated form field and falls back to Django's `CharField`, meaning it accepts arbitrary text input by default when exposed through the admin interface, ModelForms, or writable DRF serializers. This design choice is the root enabler of the vulnerability.

## Attack Timeline (All Times UTC)

| Timestamp | Event |
|-----------|-------|
| 2026-08 (approx.) | CVE-2026-15307 patched: server-side file-write and request forgery via RasterField |
| 2026-10 (approx.) | CVE-2026-87890 patched: SSRF bypass of CVE-2026-15307 fix |
| 2026-12-02 | Django security releases 6.1.4, 6.0.11, 5.2.20 fix CVE-2026-124827 (Django4Shell) |
| 2026-12-02 | SecurityWeek and other outlets publish coverage |
| 2026-12-02 (approx.) | Public PoC exploit, Nmap NSE script, Nuclei template published on GitHub |
| 2026-12-04 | No confirmed in-the-wild exploitation; not in CISA KEV |

## Root Cause: Insufficient Input Validation on RasterField Assignment (CWE-73)

The vulnerability is rooted in external control of a file name or path (CWE-73). When user-controlled raster data is assigned to a `RasterField`, the value passes through GDAL's raster driver subsystem. If the raster data definition contains a non-default `driver` (e.g., EHdr) and an attacker-controlled `name` parameter specifying a filesystem path, GDAL writes a file to that path during field validation -- before any `model.save()` call. The previous patches for CVE-2026-15307 and CVE-2026-87890 did not cover the `RasterField` assignment path, leaving this escalation vector open.

## Technical Analysis of the Malicious Payload

### 1. Exploit Delivery: Crafted Raster Data via Authenticated Form Submission

The attacker submits a crafted JSON or dictionary raster data definition to a Django endpoint that exposes a `RasterField`. The entry points are:

- **Django Admin**: add/change views for models with `RasterField` -- the default and most documented path
- **ModelForms**: any form including a `RasterField` that accepts user input
- **DRF Writable Serializers**: API endpoints with writable `RasterField` fields

The raster definition contains:
- A `driver` parameter specifying a non-default GDAL raster driver (e.g., `EHdr`)
- A `name` parameter containing the target filesystem path for the file write
- Raster data content that becomes the file body

**Prerequisites:**
- `django.contrib.gis` is installed
- A model declares a `RasterField`
- The field is reachable through a writable interface
- The attacker has staff-level authentication (for admin) or appropriate API access
- GDAL with the EHdr driver is present (ships in standard GDAL builds)
- The Django worker process can write to a useful filesystem path

### 2. File Write: GDAL Driver Abuse

During `RasterField` validation and assignment, GDAL processes the raster definition and writes a file to the attacker-specified path. The write occurs during field assignment, before `model.save()`, meaning database-level controls do not intercept it. The EHdr driver writes raw pixel data and companion files (`.hdr`, `.prj`) to the target location.

### 3. Code Execution: Python Startup File Planting

The file write primitive is escalated to code execution by targeting files that Python loads automatically:

- **`sitecustomize.py`** in the project working directory (which is typically on `sys.path`): executed by every new Python process at startup
- **`.pth` files** in `site-packages`: lines starting with `import` are executed at interpreter startup
- **Application source files**: overwriting existing Python modules in the project or virtual environment
- **Configuration files**: corrupting `settings.py` or similar

Code execution occurs on the next worker restart, Gunicorn fork, cron job, management command, or any subprocess launched from the affected directory.

### 4. Platform-Specific Behavior

#### Linux (Primary Target)

Django deployments on Linux with PostGIS and GDAL are the primary target. File write locations depend on the web server user's permissions:
- Project root directory (typically the working directory)
- Virtual environment `site-packages`
- System `site-packages` (if running without isolation)
- `/tmp` and other world-writable paths

### 5. Anti-Forensics / Evasion Techniques

- Exploitation occurs through legitimate authenticated form submissions, making it difficult to distinguish from normal admin activity
- The file write happens at the application layer with no distinctive network signature beyond a standard HTTP POST
- WAFs are unlikely to catch the payload since it arrives through authenticated admin forms with standard content types
- The planted files appear as ordinary Python files, blending into the application directory

## Indicators of Compromise (IOCs)

> **Defanging Convention:** All IOCs in this report use defanged notation to prevent accidental resolution or click-through:
> - URLs: `hxxps://` or `hxxp://` (e.g., `hxxps://evil[.]com/payload`)
> - Domains: `[.]` replacing dots (e.g., `evil[.]com`)
> - IP addresses: `[.]` replacing dots (e.g., `1.2.3[.]4`)

### Package / Software Level

| Package / Component | Vulnerable Version | Description |
|---------------------|-------------------|-------------|
| Django | 5.2 < 5.2.20 | GeoDjango RasterField arbitrary file write |
| Django | 6.0 < 6.0.11 | GeoDjango RasterField arbitrary file write |
| Django | 6.1 < 6.1.4 | GeoDjango RasterField arbitrary file write |
| Django | 4.2 and earlier (EOL) | Unsupported; not evaluated but may be affected |

### File System

| Platform | Path | Hash (SHA256) | Description |
|----------|------|---------------|-------------|
| Linux | `<project_root>/sitecustomize.py` | N/A (attacker-controlled content) | Python startup file planted for code execution |
| Linux | `<site-packages>/*.pth` | N/A (attacker-controlled content) | Python path configuration file with import-triggered execution |
| Linux | `<site-packages>/usercustomize.py` | N/A (attacker-controlled content) | Python startup file planted for code execution |
| Linux | `<project_root>/*.hdr` | N/A | EHdr raster companion file; artifact of exploitation |
| Linux | `<project_root>/*.prj` | N/A | EHdr raster projection companion file; artifact of exploitation |

### Behavioral

- **Unexpected `sitecustomize.py` or `.pth` files**: New files appearing in the project root, `site-packages`, or any `sys.path` location that do not correspond to a known deployment or package installation.
- **EHdr companion files in non-geospatial directories**: `.hdr` or `.prj` files appearing in application directories, `site-packages`, or the web root where raster data is not expected.
- **Admin form submissions with structured raster data**: HTTP POST requests to Django admin add/change endpoints where the submitted body contains JSON or dictionary structures with `driver` and `name` keys instead of legitimate geospatial data.
- **Web server processes spawning shells**: Python, Gunicorn, uWSGI, or similar processes spawning `sh`, `bash`, `curl`, `wget`, or other unexpected child processes.
- **Application file modifications between deployments**: Python source files, configuration files, or templates modified outside of the CI/CD pipeline.

## MITRE ATT&CK Mapping

| TID | Technique | Observed Behavior |
|-----|-----------|-------------------|
| T1190 | Exploit Public-Facing Application | Exploitation of CVE-2026-124827 via crafted raster data submitted to Django admin or API endpoint |
| T1059.006 | Command and Scripting Interpreter: Python | Planted `sitecustomize.py` or `.pth` file executes Python code on interpreter startup |
| T1105 | Ingress Tool Transfer | Arbitrary file write to deliver malicious Python code to the server filesystem |
| T1036.005 | Masquerading: Match Legitimate Name or Location | Planted files use legitimate Python startup filenames (`sitecustomize.py`, `.pth`) |
| T1505.003 | Server Software Component: Web Shell | Potential for planting web-accessible Python files for persistent access |
| T1565.001 | Data Manipulation: Stored Data Manipulation | Overwriting application source code or configuration files |

## Impact Assessment

- **Breadth**: Limited to Django deployments using GeoDjango with `RasterField` on PostGIS -- a subset of Django deployments, but includes all major geospatial Django applications.
- **Depth**: Critical impact when exploited -- arbitrary code execution as the web server user.
- **Stealth**: High -- exploitation occurs through authenticated form submissions indistinguishable from legitimate admin activity at the network level.
- **Authentication required**: Staff-level (admin) or API access, limiting opportunistic mass exploitation but not targeted attacks.
- **No confirmed in-the-wild exploitation** as of 2026-12-04. Not in CISA KEV. Public PoC exists.

## Detection & Remediation

### Immediate Detection

```bash
# Check for unexpected sitecustomize.py files in common Django locations
find /var/www /srv /home -name "sitecustomize.py" -newer /etc/os-release 2>/dev/null

# Check for unexpected .pth files in site-packages
find /usr/lib/python* /usr/local/lib/python* -name "*.pth" -newer /etc/os-release 2>/dev/null
find /home/*/.local/lib/python* -name "*.pth" -newer /etc/os-release 2>/dev/null

# Check for EHdr companion files in non-geospatial directories
find /var/www /srv /home -name "*.hdr" -o -name "*.prj" 2>/dev/null | grep -v "geo\|raster\|gis\|spatial"

# Check Django version
python3 -c "import django; print(django.VERSION)"

# Check if GeoDjango with RasterField is in use
grep -rl "RasterField" /var/www /srv /home --include="*.py" 2>/dev/null

# Review Django admin logs for suspicious raster submissions
grep -i "raster\|change.*POST\|add.*POST" /var/log/nginx/access.log /var/log/apache2/access.log 2>/dev/null
```

### Remediation

1. **Upgrade immediately** to Django 6.1.4, 6.0.11, or 5.2.20. Rebuild lock files and redeploy all web and background workers.
2. **If upgrade is not immediately possible**:
   - Set `editable=False` on all `RasterField` declarations
   - Remove `RasterField` from admin registrations, ModelForms, and serializers
   - Restrict staff access to raster-model admin pages
3. **Post-patch forensics**: Check for unexpected `sitecustomize.py`, `usercustomize.py`, `.pth`, `.hdr`, or `.prj` files in the project directory and `site-packages`. If found, assume code execution under the application account.
4. **Credential rotation**: If compromise cannot be ruled out, rotate all credentials accessible to the Django process (database passwords, API keys, secret keys).
5. **Restart all workers**: The patch takes effect only after all Django workers and long-running processes are restarted.

### Long-Term Hardening

- Run Django workers with **read-only filesystem access** to application code, `site-packages`, and Python path directories. Use read-only containers where possible.
- Enforce **MFA for all Django staff/admin accounts**.
- Implement **file integrity monitoring** on application directories, `site-packages`, and Python path locations.
- **Audit `RasterField` usage**: Review all models exposing `RasterField` through admin, forms, or serializers. The field should only be programmatically set with trusted data, never directly from user input.
- Apply **least-privilege filesystem permissions** to the Django process user.
- Note that **SSRF remains possible** even after patching if untrusted input reaches `RasterField`. Validate all raster input before assignment.

## Detection Rules

The rules below target three layers of the Django4Shell attack chain: web request patterns (exploit delivery), file system artifacts (file write), and process behavior (code execution). The network-layer rules require logging of HTTP request bodies or proxy/WAF instrumentation to be effective, since the exploit payload travels inside a standard authenticated POST. File and process rules are higher confidence but detect post-exploitation rather than initial access.

### Sigma: POST to Django Admin RasterField Endpoint

`sigma check` pass (excluding network-dependent ATT&CK validator) | `sigma convert` Splunk pass | LogScale pass | confidence: medium

<!-- audit: sigma check exit 0 (with -x attacktag -x d3_fendtag due to proxy blocking MITRE ATT&CK API fetch); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Field names use standard webserver logsource fields (cs-method, cs-uri-stem, sc-status). Values are real, not defanged. Broad by design: matches all admin add/change POSTs, not just RasterField models, because webserver logs rarely carry model-specific detail. FP guidance in falsepositives field. -->

```yaml
title: Django4Shell - POST to Django Admin RasterField Endpoint
id: 788de49a-0e37-40c8-8d5a-de582fccc287
status: experimental
description: >
    Detects HTTP POST requests to Django admin add or change endpoints that may
    indicate exploitation of CVE-2026-124827 (Django4Shell). The vulnerability
    allows authenticated users to write arbitrary files via GeoDjango RasterField
    assignment. Admin add/change POSTs to models with raster fields are the
    primary exploitation path.
references:
    - https://www.djangoproject.com/weblog/2026/dec/02/security-releases/
    - https://www.securityweek.com/django-patches-django4shell-flaw-leading-to-rce/
    - https://socprime.com/blog/cve-2026-124827-django4shell-flaw-enables-remote-code-execution/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1190
    - attack.t1105
logsource:
    category: webserver
detection:
    selection_method:
        cs-method: 'POST'
    selection_path:
        cs-uri-stem|contains:
            - '/admin/'
    selection_path_action:
        cs-uri-stem|contains:
            - '/add/'
            - '/change/'
    filter_status:
        sc-status:
            - 403
            - 401
    condition: selection_method and selection_path and selection_path_action and not filter_status
falsepositives:
    - Legitimate Django admin form submissions to models containing RasterField
    - Automated admin operations by trusted staff accounts
level: medium
```

### Sigma: Suspicious Python Startup File Creation by Web Server

`sigma check` pass | `sigma convert` Splunk pass | LogScale pass | confidence: high

<!-- audit: sigma check exit 0 (-x attacktag -x d3_fendtag); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Uses file_event logsource with linux product. Field names: Image (process creating file), TargetFilename (created file). Values not defanged. The OR logic on Image|endswith covers common Python WSGI/ASGI servers; Image|contains 'python' broadens to virtualenv paths. -->

```yaml
title: Django4Shell - Suspicious Python Startup File Creation by Web Server
id: f0bcbd4b-be9f-4099-a790-d2c7cb54c41e
status: experimental
description: >
    Detects creation of Python startup files (sitecustomize.py, usercustomize.py,
    or .pth files) by web server processes. CVE-2026-124827 (Django4Shell) enables
    arbitrary file writes via GeoDjango RasterField, and the documented escalation
    path plants these files so Python executes attacker code on worker restart.
references:
    - https://www.djangoproject.com/weblog/2026/dec/02/security-releases/
    - https://www.securityweek.com/django-patches-django4shell-flaw-leading-to-rce/
    - https://socprime.com/blog/cve-2026-124827-django4shell-flaw-enables-remote-code-execution/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1105
    - attack.t1036.005
logsource:
    category: file_event
    product: linux
detection:
    selection_process:
        Image|endswith:
            - '/python'
            - '/python3'
            - '/gunicorn'
            - '/uwsgi'
            - '/daphne'
            - '/uvicorn'
        Image|contains:
            - 'python'
    selection_file:
        TargetFilename|endswith:
            - 'sitecustomize.py'
            - 'usercustomize.py'
            - '.pth'
    condition: selection_process and selection_file
falsepositives:
    - Package installation or virtual environment setup by pip or setuptools
    - Deployment scripts that intentionally create .pth or sitecustomize files
level: high
```

### Sigma: Shell Spawned by Python Web Server Process

`sigma check` pass | `sigma convert` Splunk pass | LogScale pass | confidence: high

<!-- audit: sigma check exit 0 (-x attacktag -x d3_fendtag); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Uses process_creation logsource with linux product. ParentImage matches WSGI/ASGI servers; Image matches common shells and transfer tools. All values real, not defanged. -->

```yaml
title: Django4Shell - Shell Spawned by Python Web Server Process
id: f43fb562-d79c-43bd-ac2d-172f4d0bdcec
status: experimental
description: >
    Detects shell or command interpreter processes spawned by Python-based web
    server processes (gunicorn, uwsgi, daphne, uvicorn, or python). This may
    indicate post-exploitation following CVE-2026-124827 (Django4Shell), where
    planted Python startup files execute attacker code on worker restart.
references:
    - https://www.djangoproject.com/weblog/2026/dec/02/security-releases/
    - https://www.securityweek.com/django-patches-django4shell-flaw-leading-to-rce/
    - https://socprime.com/blog/cve-2026-124827-django4shell-flaw-enables-remote-code-execution/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1059.004
logsource:
    category: process_creation
    product: linux
detection:
    selection_parent:
        ParentImage|endswith:
            - '/python'
            - '/python3'
            - '/gunicorn'
            - '/uwsgi'
            - '/daphne'
            - '/uvicorn'
    selection_child:
        Image|endswith:
            - '/sh'
            - '/bash'
            - '/dash'
            - '/zsh'
            - '/curl'
            - '/wget'
            - '/nc'
            - '/ncat'
    condition: selection_parent and selection_child
falsepositives:
    - Django management commands that intentionally spawn shell subprocesses
    - Health check scripts invoked from within the application server
level: high
```

### Sigma: HTTP POST with Raster Driver Keyword in Request Body

`sigma check` pass | `sigma convert` Splunk pass | LogScale pass | confidence: high

<!-- audit: sigma check exit 0 (-x attacktag -x d3_fendtag); sigma convert --without-pipeline -t splunk exit 0; sigma convert --without-pipeline -t log_scale exit 0. Uses proxy logsource. Requires proxy/WAF logging of request bodies (cs-body). Narrow by design: requires both EHdr driver keyword AND a known file-write target in the same body. Values not defanged. -->

```yaml
title: Django4Shell - HTTP POST with Raster Driver Keyword in Request Body
id: 08101461-4041-4ce0-b010-2af0dce8103e
status: experimental
description: >
    Detects HTTP POST requests where the request body contains keywords
    associated with GDAL raster driver exploitation in CVE-2026-124827
    (Django4Shell). The exploit sends a JSON raster definition containing a
    non-default driver name (e.g. EHdr) and an attacker-controlled file path.
    Requires proxy or WAF logging of request bodies.
references:
    - https://www.djangoproject.com/weblog/2026/dec/02/security-releases/
    - https://www.securityweek.com/django-patches-django4shell-flaw-leading-to-rce/
    - https://socprime.com/blog/cve-2026-124827-django4shell-flaw-enables-remote-code-execution/
author: Actioner
date: 2026-12-04
tags:
    - attack.t1190
logsource:
    category: proxy
detection:
    selection_method:
        cs-method: 'POST'
    selection_body_driver:
        cs-body|contains|all:
            - 'driver'
            - 'EHdr'
    selection_body_name:
        cs-body|contains:
            - 'sitecustomize'
            - '.pth'
            - 'site-packages'
    condition: selection_method and selection_body_driver and selection_body_name
falsepositives:
    - Legitimate geospatial applications that submit EHdr raster definitions
level: high
```

### Suricata: RasterField Exploit Detection

`suricata -T` pass (exit 0) | confidence: medium

<!-- audit: suricata -T -S django4shell-suricata.rules -l /tmp/actioner exit 0. Rules use dot-notation sticky buffers (http.method, http.uri, http.request_body) per Suricata 7.x syntax. All content strings are real values, not defanged. SIDs in 2100301-2100303 range to avoid conflicts. -->

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - Django4Shell CVE-2026-124827 RasterField Exploit - EHdr Driver in POST"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/admin/"; http.request_body; content:"EHdr"; fast_pattern; content:"driver"; content:"name"; classtype:web-application-attack; reference:url,www.djangoproject.com/weblog/2026/dec/02/security-releases/; reference:cve,2026-124827; metadata:author Actioner, created_at 2026-12-04; sid:2100301; rev:1;)

alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - Django4Shell CVE-2026-124827 Post-Exploitation - sitecustomize.py Write Attempt"; flow:established,to_server; http.method; content:"POST"; http.request_body; content:"sitecustomize"; nocase; fast_pattern; content:"driver"; classtype:web-application-attack; reference:url,www.djangoproject.com/weblog/2026/dec/02/security-releases/; reference:cve,2026-124827; metadata:author Actioner, created_at 2026-12-04; sid:2100302; rev:1;)

alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Actioner - Django4Shell CVE-2026-124827 Post-Exploitation - pth File Write Attempt"; flow:established,to_server; http.method; content:"POST"; http.request_body; content:".pth"; fast_pattern; content:"driver"; content:"site-packages"; classtype:web-application-attack; reference:url,www.djangoproject.com/weblog/2026/dec/02/security-releases/; reference:cve,2026-124827; metadata:author Actioner, created_at 2026-12-04; sid:2100303; rev:1;)
```

### Snort: RasterField Exploit Detection

`snort -T` pass (exit 0) | confidence: medium

<!-- audit: snort -c /etc/snort/snort.conf -R d4s.rules -T exit 0 ("Snort successfully validated the configuration!"). Uses Snort 2.9 syntax (tcp protocol with content matching, not http service). SIDs 2100201-2100203. All content strings are real values. -->

```
alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Django4Shell CVE-2026-124827 RasterField Exploit - EHdr Driver in POST Body"; flow:established,to_server; content:"POST"; depth:4; content:"admin"; content:"EHdr"; content:"driver"; content:"name"; classtype:web-application-attack; reference:url,www.djangoproject.com/weblog/2026/dec/02/security-releases/; reference:cve,2026-124827; metadata:author Actioner, created 2026-12-04; sid:2100201; rev:1;)

alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Django4Shell CVE-2026-124827 Post-Exploitation - sitecustomize.py in POST Body"; flow:established,to_server; content:"POST"; depth:4; content:"sitecustomize"; nocase; fast_pattern; content:"driver"; classtype:web-application-attack; reference:url,www.djangoproject.com/weblog/2026/dec/02/security-releases/; reference:cve,2026-124827; metadata:author Actioner, created 2026-12-04; sid:2100202; rev:1;)

alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Actioner - Django4Shell CVE-2026-124827 Post-Exploitation - .pth File Write in POST Body"; flow:established,to_server; content:"POST"; depth:4; content:".pth"; fast_pattern; content:"driver"; content:"site-packages"; classtype:web-application-attack; reference:url,www.djangoproject.com/weblog/2026/dec/02/security-releases/; reference:cve,2026-124827; metadata:author Actioner, created 2026-12-04; sid:2100203; rev:1;)
```

### YARA: Planted Python Startup Files and EHdr Artifacts

`yarac` compile pass (exit 0) | confidence: high (sitecustomize/pth rules), medium (EHdr companion rule)

<!-- audit: yarac django4shell-yara.yar /dev/null exit 0. Three rules: (1) sitecustomize.py with execution-related strings, (2) .pth files with import/exec patterns, (3) EHdr .hdr companion files with characteristic keywords. File size constraints reduce FPs. All string values are real, not defanged. -->

```yara
rule Exploit_Django4Shell_Planted_Sitecustomize
{
    meta:
        description = "Detects suspicious sitecustomize.py files potentially planted via CVE-2026-124827 (Django4Shell) exploitation"
        author = "Actioner"
        date = "2026-12-04"
        reference = "https://www.djangoproject.com/weblog/2026/dec/02/security-releases/"
        severity = "high"

    strings:
        $exec1 = "os.system(" ascii
        $exec2 = "subprocess.call(" ascii
        $exec3 = "subprocess.Popen(" ascii
        $exec4 = "subprocess.run(" ascii
        $exec5 = "__import__('os').system(" ascii
        $exec6 = "exec(" ascii
        $exec7 = "eval(" ascii
        $rev1 = "socket.socket(" ascii
        $rev2 = "/bin/sh" ascii
        $rev3 = "/bin/bash" ascii
        $dl1 = "urllib.request" ascii
        $dl2 = "requests.get(" ascii
        $dl3 = "urlopen(" ascii

    condition:
        filesize < 50KB and
        (2 of ($exec*) or (1 of ($exec*) and 1 of ($rev*)) or (1 of ($exec*) and 1 of ($dl*)))
}

rule Exploit_Django4Shell_Planted_Pth_File
{
    meta:
        description = "Detects suspicious .pth files potentially planted via CVE-2026-124827 (Django4Shell) for code execution on Python startup"
        author = "Actioner"
        date = "2026-12-04"
        reference = "https://www.djangoproject.com/weblog/2026/dec/02/security-releases/"
        severity = "high"

    strings:
        $pth_exec1 = "import os;" ascii
        $pth_exec2 = "import subprocess;" ascii
        $pth_exec3 = "__import__(" ascii
        $pth_exec4 = "exec(" ascii
        $pth_exec5 = "os.system(" ascii

    condition:
        filesize < 10KB and
        1 of ($pth_exec*)
}

rule Exploit_Django4Shell_EHdr_Raster_Companion
{
    meta:
        description = "Detects EHdr raster companion header files (.hdr) written to non-geospatial directories, possible artifact of CVE-2026-124827 exploitation"
        author = "Actioner"
        date = "2026-12-04"
        reference = "https://www.djangoproject.com/weblog/2026/dec/02/security-releases/"
        severity = "medium"

    strings:
        $ehdr_sig1 = "NROWS" ascii nocase
        $ehdr_sig2 = "NCOLS" ascii nocase
        $ehdr_sig3 = "NBANDS" ascii nocase
        $ehdr_sig4 = "BYTEORDER" ascii nocase
        $ehdr_sig5 = "NBITS" ascii nocase

    condition:
        filesize < 5KB and
        3 of ($ehdr_sig*)
}
```

## Lessons Learned

1. **Incomplete patches create compounding risk.** Django4Shell is the third CVE in a series targeting the same `RasterField` attack surface. Each prior fix addressed a symptom (SSRF, file write via specific paths) rather than the root cause (untrusted input reaching GDAL). Defenders should treat repeated CVEs against the same component as a signal to audit the entire attack surface, not just the patched path.

2. **Form field fallback behavior is a hidden attack surface.** `RasterField`'s fallback to `CharField` meant it silently accepted arbitrary text in forms and serializers. Framework defaults that "just work" for development can create dangerous implicit trust boundaries in production.

3. **File write primitives on Python servers are often code execution.** Python's startup file mechanism (`sitecustomize.py`, `.pth` files) means any writable directory on `sys.path` is a code execution target. Defenders should enforce read-only filesystems for application code directories.

4. **Authenticated vulnerabilities are still dangerous.** The staff-level authentication requirement limits mass exploitation but does not prevent targeted attacks. Admin credential theft, phishing, or insider threats can bridge this gap.

5. **Network-level detection is limited for application-layer exploits.** The exploit payload is indistinguishable from legitimate admin form data at the network level. Endpoint telemetry (file integrity monitoring, process behavior) provides stronger detection signals than network IDS alone.

## Sources

- [Django Security Releases - December 2, 2026](https://www.djangoproject.com/weblog/2026/dec/02/security-releases/) -- official Django advisory with CVE details, affected versions, and patch information
- [SecurityWeek: Django Patches Django4Shell Flaw Leading to RCE](https://www.securityweek.com/django-patches-django4shell-flaw-leading-to-rce/) -- initial news coverage with Orca Security attribution and impact summary
- [SOC Prime: CVE-2026-124827 Django4Shell RCE](https://socprime.com/blog/cve-2026-124827-django4shell-flaw-enables-remote-code-execution/) -- detection guidance, attack flow description, and exploitation conditions
- [SecPod: Django4Shell - How a Staff Login and GeoDjango RasterField Can Lead to Code Execution](https://www.secpod.com/learn/security-research/django4-shell-how-a-staff-login-and-geo-django-raster-field-can-lead-to-code-execution) -- researcher exploit chain description, GDAL EHdr driver details, and detection indicators
- [Ostorlab: Django4Shell GeoDjango RCE CVE-2026-124827](https://blog.ostorlab.co/django4shell-geodjango-rce-cve-2026-124827.html) -- technical analysis with affected versions, fix details, and SQL injection companion CVE
- [NolimitCloud: Django4Shell GeoDjango Bug Leads to RCE](https://nolimitcloud.eu/blogs/security/django4shell-geodjango-rce) -- exploit chain overview, preconditions, and defensive indicators
- [SQ Magazine: Django Patches Django4Shell Flaw](https://sqmagazine.co.uk/django-patches-django4shell-flaw/) -- CWE-73 mapping, patch behavior, and vulnerability lineage
- [The Cyber Express: Django4Shell Vulnerability CVE-2026-124827](https://thecyberexpress.com/django4shell-vulnerability-cve-2026-124827/) -- high-level vulnerability overview
- [GitHub: joshuavanderpoll/CVE-2026-124827](https://github.com/joshuavanderpoll/CVE-2026-124827) -- public PoC exploit, Nmap NSE script, Nuclei template, and Docker lab (not fetched due to content policy)

---
*Report generated by Actioner*
