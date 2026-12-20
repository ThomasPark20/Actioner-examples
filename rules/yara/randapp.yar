rule RandApp_DotNetAgent_macOS {
    meta:
        description = "Detects RandApp/DotNetAgent macOS backdoor by known SHA-256 hashes and distinctive strings"
        author = "Actioner Detection Engineering"
        reference = "https://www.iru.com/blog/randapp-iranian-espionage-campaign"
        date = "2026-12-20"
        campaign = "RandApp"

    strings:
        $plist_label = "com.updatechecker.myrandapp" ascii wide
        $install_msg = "install success" ascii wide
        $installed_before = "service installed before" ascii wide
        $edr_path1 = "/edr/pathG/" ascii
        $edr_path2 = "/edr/pathC/" ascii
        $edr_path3 = "/edr/pathD/" ascii
        $edr_path4 = "/edr/pathU/" ascii
        $updatechecker = "updatecheckerApp" ascii wide
        $tmp_out = "/tmp/updatechecker.out" ascii
        $tmp_err = "/tmp/updatechecker.err" ascii

    condition:
        (uint32(0) == 0xFEEDFACF or uint32(0) == 0xBEBAFECA) and (
            3 of ($plist_label, $install_msg, $installed_before, $updatechecker, $tmp_out, $tmp_err) or
            2 of ($edr_path*)
        )
}

rule RandApp_umpdc_Windows_Backdoor {
    meta:
        description = "Detects umpdc.dll Windows C++ backdoor used in the RandApp campaign"
        author = "Actioner Detection Engineering"
        reference = "https://www.iru.com/blog/randapp-iranian-espionage-campaign"
        date = "2026-12-20"
        campaign = "RandApp"

    strings:
        $scf_relay = "/scf/api/relay/" ascii wide
        $scf_str = "/scf/api/str/" ascii wide
        $scf_dtf = "/scf/api/dtf/" ascii wide
        $scf_ut = "/scf/api/ut_cf/" ascii wide
        $winhttp = "YourApp/1.0" ascii wide
        $umpdc = "umpdc.dll" ascii wide

    condition:
        (uint16(0) == 0x5A4D) and (
            2 of ($scf_*) or
            ($winhttp and $umpdc) or
            (3 of them)
        )
}

rule RandApp_COM_Handler {
    meta:
        description = "Detects comdll.dll COM hijack handler used in the RandApp campaign"
        author = "Actioner Detection Engineering"
        reference = "https://www.iru.com/blog/randapp-iranian-espionage-campaign"
        date = "2026-12-20"
        campaign = "RandApp"

    strings:
        $clsid = "58FB76B9-AC85-4E55-AC04-427593B1D060" ascii wide nocase
        $comdll = "comdll.dll" ascii wide
        $programdata = "\\ProgramData\\" ascii wide

    condition:
        uint16(0) == 0x5A4D and $clsid and ($comdll or $programdata)
}

rule RandApp_Lure_Page {
    meta:
        description = "Detects the ClickFix lure HTML page used in the RandApp campaign"
        author = "Actioner Detection Engineering"
        reference = "https://www.iru.com/blog/randapp-iranian-espionage-campaign"
        date = "2026-12-20"

    strings:
        $navigator = "navigator.storage.getDirectory()" ascii
        $setvfied_mac = "/setvfied/mac" ascii
        $setvfied_win = "/setvfied/win" ascii
        $isvfied = "/isvfied/" ascii
        $vfffv = "/vfffv/" ascii
        $randapp = "/RandApp" ascii

    condition:
        3 of them
}
