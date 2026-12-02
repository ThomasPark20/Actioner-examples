rule TrojanPony_MopsStealer_Indicators
{
    meta:
        description = "Detects MopsStealer malware components from the TrojanPony supply-chain campaign based on mutex, file paths, registry keys, and C2 infrastructure strings"
        author = "Actioner"
        date = "2026-12-02"
        reference = "https://www.air.security/blog-posts/trojanpony"
        hash1 = "d38ac892a4246ec062a7b01afd3bb9deabb73c2c5f033a3fbc2b55c7d28e4bf6"
        hash2 = "8c51bf0dbf8e71ab312020afc596dd0bdbf6d1124cc56df6d640fdba8d474d87"
        hash3 = "fb65648e4f4a7b838a696ae2b273ba916e50d5956123b667a762a09bd5773144"
        hash4 = "32481ad9e507fcc4c4238b8502177f8bcf3d731dc94ce63a974589d590d67765"

    strings:
        $mutex = "RuntimeBrokerAds" ascii wide
        $path1 = "ProgramData\\Windows\\Microsoft\\RuntimeBroker.exe" ascii wide
        $c2_1 = "mopsikimilie.cc" ascii wide
        $c2_2 = "mopsteam.cc" ascii wide
        $c2_3 = "moooooooooooops.cv" ascii wide
        $reg1 = "Software\\WinRAR\\Libs" ascii wide
        $reg2 = "Software\\Microsoft\\EventSystem" ascii wide
        $task1 = "SvcRestartTaskWindowsLogins" ascii wide
        $task2 = "ProgramDataUpdate" ascii wide
        $task3 = "MicrosoftUpdaterMachineCore" ascii wide
        $task4 = "ScheduledDef" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($mutex and $path1) or
            (any of ($c2_*) and $mutex) or
            (2 of ($task*) and $path1) or
            (any of ($reg*) and $mutex)
        )
}

rule TrojanPony_Malicious_LibCurl_DLL
{
    meta:
        description = "Detects malicious libcurl.dll used for DLL side-loading in the TrojanPony campaign, which exports 56 fake curl functions"
        author = "Actioner"
        date = "2026-12-02"
        reference = "https://www.air.security/blog-posts/trojanpony"
        hash1 = "8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef"
        hash2 = "d7415fedc5dc8953f7010a56e334d51eda27857470f76decd447509de204e6c6"
        hash3 = "c6e25ad06f8a958a57e96662ebd9940512b0def50435a2c62dca33e3d7e0c514"

    strings:
        $mutex = "RuntimeBrokerAds" ascii wide
        $defender1 = "Add-MpPreference" ascii wide
        $defender2 = "-ExclusionPath" ascii wide
        $path1 = "ProgramData\\Windows\\Microsoft" ascii wide
        $c2_1 = "mopsikimilie.cc" ascii wide
        $c2_2 = "mopsteam.cc" ascii wide
        $c2_3 = "moooooooooooops.cv" ascii wide
        $export1 = "curl_easy_init" ascii
        $export2 = "curl_easy_perform" ascii
        $export3 = "curl_easy_cleanup" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 500KB and
        (all of ($export*)) and
        (
            $mutex or
            ($defender1 and $defender2) or
            $path1 or
            any of ($c2_*)
        )
}
