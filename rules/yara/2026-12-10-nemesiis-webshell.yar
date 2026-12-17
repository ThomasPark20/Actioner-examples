rule Exploit_NemesIIS_CVE_2026_142748_ASPX_Payload
{
    meta:
        description = "Detects ASPX files containing NemesIIS exploit artifacts - WScript.Shell or Process.Start invocations combined with VB.NET compilation markers characteristic of CVE-2026-142748 code injection"
        author = "Actioner"
        date = "2026-12-10"
        reference = "https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/"
        severity = "critical"

    strings:
        $aspx_header = "<%@ " ascii nocase
        $exec1 = "WScript.Shell" ascii nocase
        $exec2 = "System.Diagnostics.Process" ascii nocase
        $exec3 = "Process.Start" ascii nocase
        $vbc1 = "CodeDom" ascii nocase
        $vbc2 = "CompilerParameters" ascii nocase
        $vbc3 = "GenerateInMemory" ascii nocase
        $traverse1 = "WinSxS" ascii nocase
        $traverse2 = "machineKey" ascii nocase

    condition:
        filesize < 500KB and
        $aspx_header and
        (1 of ($exec*)) and
        (1 of ($vbc*) or 1 of ($traverse*))
}

/* revision: TDGate/FinalNimAgent stager rule DROPPED — "td-agent" (nocase) collides with
   Treasure Data's widely-deployed log collector (FP trap); remaining branches (certutil,
   encoded PS) are generic post-exploitation patterns, not NemesIIS-specific. No viable
   TDGate-specific detection without published IOCs. */
