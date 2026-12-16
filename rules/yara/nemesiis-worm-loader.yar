rule Worm_NemesIIS_Autohunt_Loader
{
    meta:
        description = "Detects NemesIIS Autohunt worm loader via distinctive strings and status markers"
        author = "Actioner"
        date = "2026-12-16"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/"
        hash = "3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647"
        severity = "critical"

    strings:
        $marker1 = "NEMESIIS-END" ascii wide
        $marker2 = "NEMESIIS-DL:OK" ascii wide
        $marker3 = "NEMESIIS-RUN:OK" ascii wide
        $marker4 = "NEMESIIS-DL:FAIL" ascii wide
        $marker5 = "NemesIISEND-9c1f" ascii wide
        $marker6 = "ENDNMSS" ascii wide
        $ua = "autohunt/1.0" ascii wide
        $url1 = "/iispost.php" ascii wide
        $url2 = "/sys/iis.exe" ascii wide
        $url3 = "/sys/sihosts.exe" ascii wide
        $task1 = "WinDefUpd" ascii wide
        $task2 = "WinDefUpdBoot" ascii wide

    condition:
        filesize < 10MB and
        (3 of ($marker*) or ($ua and 1 of ($url*)) or (1 of ($marker*) and 1 of ($task*)))
}

rule Worm_NemesIIS_Autohunt_Worm_Component
{
    meta:
        description = "Detects the NemesIIS Autohunt worm propagation component"
        author = "Actioner"
        date = "2026-12-16"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/"
        hash = "02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41"
        severity = "critical"

    strings:
        $ua = "autohunt/1.0" ascii wide
        $marker1 = "NEMESIIS" ascii wide
        $scan1 = "ipdeny.com" ascii wide
        $path1 = "/iispost.php" ascii wide
        $task = "WinDefUpd" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        $ua and
        2 of ($marker1, $scan1, $path1, $task)
}
