/*
    YARA rules for CVE-2026-142748 (NemesIIS)
    Detects artifacts of exploitation in ASP.NET temporary compilation files
    and IIS worker process memory dumps.
    Author: Actioner
    Date: 2026-12-09
*/

rule NemesIIS_CVE_2026_142748_Injected_VB_Compilation
{
    meta:
        description = "Detects VB.NET compilation artifacts from CVE-2026-142748 exploitation in ASP.NET Temporary Files or w3wp.exe memory"
        author = "Actioner"
        date = "2026-12-09"
        reference = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748"
        cve = "CVE-2026-142748"
        severity = "critical"

    strings:
        // ExternalSource directive with WinSxS path - hallmark of the exploit
        $ext_source_winsxs = "#ExternalSource" ascii wide
        $winsxs_path = "WinSxS" ascii wide nocase
        $aspnet_webadmin = "aspnet_webadmin" ascii wide nocase

        // Injected VB.NET type initializer pattern
        $shared_sub_new = "Shared Sub New" ascii wide

        // Unicode breakout characters in generated source
        $curly_left = { E2 80 9C }   // U+201C LEFT DOUBLE QUOTATION MARK
        $curly_right = { E2 80 9D }  // U+201D RIGHT DOUBLE QUOTATION MARK
        $line_sep = { E2 80 A8 }     // U+2028 LINE SEPARATOR

        // PoC marker strings
        $marker_nemesiis = "NEMESIIS-RCE:" ascii wide
        $marker_header = "X-NemesIIS:" ascii wide

    condition:
        (($ext_source_winsxs and $winsxs_path) or
         ($ext_source_winsxs and $aspnet_webadmin) or
         ($shared_sub_new and ($curly_left or $curly_right or $line_sep)) or
         $marker_nemesiis or
         $marker_header)
}

rule NemesIIS_CVE_2026_142748_Exploit_Script
{
    meta:
        description = "Detects CVE-2026-142748 NemesIIS exploit scripts and PoC tools"
        author = "Actioner"
        date = "2026-12-09"
        reference = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748"
        cve = "CVE-2026-142748"
        severity = "high"

    strings:
        $cve_id = "CVE-2026-142748" ascii wide nocase
        $vuln_name1 = "NemesIIS" ascii wide nocase
        $vuln_name2 = "nemesiis" ascii wide nocase

        // URL-encoded Unicode breakout characters commonly in exploit scripts
        $enc_left_quote = "%e2%80%9c" ascii wide nocase
        $enc_right_quote = "%e2%80%9d" ascii wide nocase
        $enc_line_sep = "%e2%80%a8" ascii wide nocase

        // Exploit chain indicators
        $cookieless = "/(S(" ascii wide
        $triple_dot = "/.../" ascii wide
        $winsxs = "winsxs" ascii wide nocase
        $aspnet_webadmin2 = "aspnet_webadmin" ascii wide nocase

    condition:
        ($cve_id or $vuln_name1 or $vuln_name2) and
        (2 of ($enc_left_quote, $enc_right_quote, $enc_line_sep, $cookieless, $triple_dot, $winsxs, $aspnet_webadmin2))
}
