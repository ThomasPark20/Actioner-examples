rule NemesIIS_WebShell_CVE_2026_142748
{
    meta:
        description = "Detects NemesIIS web shell ASPX files dropped via CVE-2026-142748 exploitation, keying on the _vti_ naming convention and common web shell functions"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://www.huntress.com/blog/nemesiis-iis-rce"

    strings:
        $name = "_vti_" ascii wide
        $ext = ".aspx" ascii wide nocase
        $fn1 = "ProcessStartInfo" ascii wide
        $fn2 = "System.Diagnostics" ascii wide
        $fn3 = "Request.Form" ascii wide
        $fn4 = "eval(" ascii wide nocase
        $fn5 = "Page_Load" ascii wide

    condition:
        filesize < 50KB and $name and $ext and 2 of ($fn*)
}
