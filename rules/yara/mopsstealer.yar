rule MopsStealer_Loader_libcurl_DLL
{
    meta:
        description = "Detects malicious libcurl.dll loader used in TrojanPony campaign for DLL side-loading via Notepad++ GUP.exe"
        author = "Actioner Research"
        date = "2026-12-01"
        reference = "https://air.security/blog-posts/trojanpony"
        hash1 = "8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef"
        hash2 = "d7415fedc5dc8953f7010a56e334d51eda27857470f76decd447509de204e6c6"
        hash3 = "c6e25ad06f8a958a57e96662ebd9940512b0def50435a2c62dca33e3d7e0c514"
        hash4 = "1af1badc7e9714ad80236e5272a2474ae6be053a5edd2d6208e02fa656423072"
        hash5 = "6b17049a3c165093849f37cdcfda1858248c742c0cad45a2f049eb14b7d4e24b"
        hash6 = "cb01d145768463e1ea16de2e490fbddb1f0d53599cf154d78fead5feb54a1c5e"
        hash7 = "7559c583a38c62cad5632b2e3d049821077ccd2ec27949c5860b8b2881fe2cb8"

    strings:
        $dll_name = "libcurl.dll" ascii wide
        $mutex = "Global\\RuntimeBrokerAds" ascii wide
        $path1 = "C:\\ProgramData\\Windows\\Microsoft\\RuntimeBroker.exe" ascii wide
        $path2 = "ProgramData\\Windows\\Microsoft" ascii wide
        $ps_exclusion = "Add-MpPreference" ascii wide
        $ps_hidden = "-WindowStyle Hidden" ascii wide nocase
        $reg1 = "Software\\WinRAR\\Libs" ascii wide
        $reg2 = "Software\\Microsoft\\EventSystem" ascii wide
        $task1 = "SvcRestartTaskWindowsLogins" ascii wide
        $task2 = "ProgramDataUpdate" ascii wide
        $task3 = "ScheduledDef" ascii wide
        $task4 = "MicrosoftUpdaterMachineCore" ascii wide
        $c2_1 = "mopsikimilie.cc" ascii wide
        $c2_2 = "mopsteam.cc" ascii wide
        $c2_3 = "moooooooooooops.cv" ascii wide
        $c2_4 = "promptreel.xo.je" ascii wide
        $uri = "/task/" ascii wide

    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        (
            ($mutex) or
            ($path1 or $path2) and ($ps_exclusion or $ps_hidden) or
            (2 of ($task*)) or
            (2 of ($c2*)) or
            ($dll_name and $uri and 1 of ($reg*))
        )
}

rule MopsStealer_Trojan
{
    meta:
        description = "Detects MopsStealer trojan (stage 2) dropped by the TrojanPony loader"
        author = "Actioner Research"
        date = "2026-12-01"
        reference = "https://air.security/blog-posts/trojanpony"
        hash1 = "d38ac892a4246ec062a7b01afd3bb9deabb73c2c5f033a3fbc2b55c7d28e4bf6"
        hash2 = "8c51bf0dbf8e71ab312020afc596dd0bdbf6d1124cc56df6d640fdba8d474d87"
        hash3 = "fb65648e4f4a7b838a696ae2b273ba916e50d5956123b667a762a09bd5773144"
        hash4 = "32481ad9e507fcc4c4238b8502177f8bcf3d731dc94ce63a974589d590d67765"

    strings:
        $mutex = "Global\\RuntimeBrokerAds" ascii wide
        $install_path = "C:\\ProgramData\\Windows\\Microsoft\\RuntimeBroker.exe" ascii wide
        $task1 = "SvcRestartTaskWindowsLogins" ascii wide
        $task2 = "ProgramDataUpdate" ascii wide
        $task3 = "ScheduledDef" ascii wide
        $task4 = "MicrosoftUpdaterMachineCore" ascii wide
        $reg1 = "Software\\WinRAR\\Libs" ascii wide
        $reg2 = "Software\\Microsoft\\EventSystem" ascii wide
        $c2_1 = "mopsikimilie.cc" ascii wide
        $c2_2 = "mopsteam.cc" ascii wide
        $c2_3 = "moooooooooooops.cv" ascii wide

    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and
        (
            ($mutex and $install_path) or
            ($mutex and 2 of ($task*)) or
            (2 of ($c2*) and 1 of ($task*)) or
            ($install_path and 2 of ($task*) and 1 of ($reg*))
        )
}

