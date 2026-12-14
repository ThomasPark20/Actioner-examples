rule NemesIIS_Sorry_Ransomware_Indicators
{
    meta:
        description = "Detects Sorry ransomware ransom notes and NemesIIS exploitation artifacts including status markers and characteristic file paths"
        author = "Actioner"
        date = "2026-12-14"
        reference = "https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/"
        hash1 = "c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe"

    strings:
        $marker1 = "NEMESIIS-END" ascii wide
        $marker2 = "NEMESIIS-DL:OK" ascii wide
        $marker3 = "NEMESIIS-RUN:OK" ascii wide
        $marker4 = "NEMESIIS-DL:FAIL" ascii wide
        $marker5 = "NemesIISEND-9c1f" ascii wide
        $marker6 = "ENDNMSS" ascii wide
        $header1 = "X-ATOUXL" ascii
        $header2 = "X-BEEWOS" ascii
        $header3 = "X-XPRKPD" ascii
        $header4 = "X-JBWHIR" ascii
        $path1 = "DeviceHealth_" ascii wide
        $path2 = "nemesis_url" ascii wide
        $path3 = "iisexpress_worker.exe" ascii wide
        $ransom1 = ".sorry" ascii wide
        $ransom2 = "nmsadm" ascii wide

    condition:
        uint16(0) == 0x5A4D and (
            2 of ($marker*) or
            2 of ($header*) or
            (1 of ($marker*) and 1 of ($path*)) or
            ($ransom1 and $ransom2) or
            (1 of ($path*) and $ransom1)
        )
        or
        (not uint16(0) == 0x5A4D and 4 of them)
}
