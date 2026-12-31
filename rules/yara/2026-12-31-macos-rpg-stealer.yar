rule Malware_macOS_RPG_Stealer_Agent
{
    meta:
        description = "Detects RPG Stealer macOS agent binary via distinctive class names, build ID, and internal strings"
        author = "Actioner"
        date = "2026-12-31"
        reference = "https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/"
        hash = "0b24eff0b09dee087fbd1a2e8f1439a33eafa41e0a71afb7cd5cca1feedb571e"
        severity = "critical"

    strings:
        $cls1 = "KSAgent" ascii
        $cls2 = "KSCollector" ascii
        $cls3 = "KSPersist" ascii
        $cls4 = "KSHVNC" ascii
        $cls5 = "KSPasswordPrompt" ascii
        $cls6 = "KSWalletPrompt" ascii
        $build = "final110" ascii
        $section = "__appzip" ascii
        $signer = "Chrome.Updater" ascii
        $log = "rpg_hvnc_trace.log" ascii
        $pref = "rpg.auto_collection.at" ascii
        $lock = ".agent.lock" ascii
        $flag1 = "--notes-worker" ascii
        $flag2 = "--fda-probe" ascii

    condition:
        (uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xBEBAFECA or uint32(0) == 0xCAFEBABE) and
        filesize < 5MB and
        (4 of ($cls*) or ($build and 2 of ($cls*)) or ($section and 2 of ($cls*)) or ($log and $build) or ($signer and $build and 1 of ($cls*)) or ($pref and 2 of ($cls*)) or ($lock and $build and $log) or (1 of ($flag*) and 2 of ($cls*)))
}

rule Malware_macOS_RPG_Stealer_Loader
{
    meta:
        description = "Detects RPG Stealer loader binary via encrypted payload section and signing identifier"
        author = "Actioner"
        date = "2026-12-31"
        reference = "https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/"
        severity = "medium"

    strings:
        $section = "__appzip" ascii
        $signer = "Chrome.Updater" ascii
        $sig1 = "certificate pin rejected" ascii
        $sig2 = "signature mode=shared" ascii
        $sig3 = "com.apple.systemservices.launcher" ascii

    condition:
        (uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xBEBAFECA or uint32(0) == 0xCAFEBABE) and
        filesize < 5MB and
        $section and
        ($signer or 2 of ($sig*))
}
