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

rule Exploit_NemesIIS_CVE_2026_142748_TDGate_Stager
{
    meta:
        description = "Detects obfuscated PowerShell stager associated with TDGate/td-agent delivery, observed in NemesIIS post-exploitation campaigns"
        author = "Actioner"
        date = "2026-12-10"
        reference = "https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/"
        severity = "high"

    strings:
        $ps_enc = "-encodedcommand" ascii nocase fullword
        $ps_bypass = "-executionpolicy" ascii nocase
        $ps_hidden = "-windowstyle hidden" ascii nocase
        $tdgate1 = "td-agent" ascii nocase
        $tdgate2 = "TDGate" ascii nocase
        $certutil = "certutil" ascii nocase
        $urlcache = "urlcache" ascii nocase
        $split = "-split" ascii nocase
        $iex = "IEX" ascii nocase
        $downloadstring = "DownloadString" ascii nocase

    condition:
        filesize < 1MB and
        (
            (1 of ($tdgate*)) or
            ($certutil and $urlcache and $split) or
            ($ps_enc and ($ps_bypass or $ps_hidden) and ($iex or $downloadstring))
        )
}
