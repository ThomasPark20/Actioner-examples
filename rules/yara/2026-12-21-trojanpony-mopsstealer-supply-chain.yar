rule MopsStealer_Loader_DLL_Sideload
{
    meta:
        description = "Detects the malicious libcurl.dll used in the TrojanPony campaign for DLL sideloading via renamed Notepad++ updater GUP.exe. The DLL exports fake curl functions and is typically padded to 8-16 MB."
        author = "Actioner"
        date = "2026-12-21"
        reference = "https://cybersecuritynews.com/password-stealing-malware-fake/"
        reference2 = "https://intel.threadlinqs.com/threat/TL-2026-7087"
        hash1 = "8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef"
        hash2 = "1af1badc7e9714ad80236e5272a2474ae6be053a5edd2d6208e02fa656423072"

    strings:
        $gup_xml = "gup.xml" ascii wide
        $RuntimeBroker = "RuntimeBroker" ascii wide
        $ProgramData_path = "\\ProgramData\\Windows\\Microsoft\\" ascii wide
        $curl_export1 = "curl_easy_init" ascii
        $curl_export2 = "curl_easy_setopt" ascii
        $curl_export3 = "curl_easy_perform" ascii
        $defender_excl = "Add-MpPreference" ascii wide
        $gpupdate = "gpupdate /force" ascii wide
        $mutex = "RuntimeBrokerAds" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize > 2MB and
        (
            ($mutex) or
            ($ProgramData_path and $RuntimeBroker) or
            ($gup_xml and $defender_excl and any of ($curl_export*)) or
            (3 of ($curl_export*) and $defender_excl and $gpupdate)
        )
}

rule MopsStealer_Trojan_Strings
{
    meta:
        description = "Detects known MopsStealer and TrojanPony loader samples by C2 domain strings, mutex name, and persistence path"
        author = "Actioner"
        date = "2026-12-21"
        reference = "https://cybersecuritynews.com/password-stealing-malware-fake/"
        hash1 = "d38ac892a4246ec062a7b01afd3bb9deabb73c2c5f033a3fbc2b55c7d28e4bf6"
        hash2 = "8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef"
        hash3 = "d7415fedc5dc8953f7010a56e334d51eda27857470f76decd447509de204e6c6"
        hash4 = "c6e25ad06f8a958a57e96662ebd9940512b0def50435a2c62dca33e3d7e0c514"
        hash5 = "6b17049a3c165093849f37cdcfda1858248c742c0cad45a2f049eb14b7d4e24b"
        hash6 = "af18633723e6529824d6dc2f75cf8242d41d83802f8bd924163f23028ac45c33"

    strings:
        $s1 = "mopsikimilie" ascii wide nocase
        $s2 = "mopsteam" ascii wide nocase
        $s3 = "moooooooooooops" ascii wide nocase
        $s4 = "duckdns.org" ascii wide
        $mutex = "RuntimeBrokerAds" ascii wide
        $path = "\\ProgramData\\Windows\\Microsoft\\RuntimeBroker.exe" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            any of ($s1, $s2, $s3) or
            ($mutex and $path) or
            ($s4 and $mutex)
        )
}

rule InstallFix_KeyTheft_Binary
{
    meta:
        description = "Detects the embedded key-theft program used in the InstallFix campaign to defeat Chrome App-Bound Encryption by hijacking browser elevation service calls"
        author = "Actioner"
        date = "2026-12-21"
        reference = "https://pushsecurity.com/blog/installfix-campaign-teardown-fake-install-pages-bing-seo-poisoning"
        hash_x64 = "6b62b9e6bbbbdbae48a8ffcc3b90ab5da3dac9c7c327009c738db54a21dc0a8e"
        hash_x86 = "1cf0b466bf51e19650cc84d393f4d45549e306743865e5eaeb8c0990018273f8"

    strings:
        $flicknr4 = "flicknr4.com" ascii wide nocase
        $mile9376 = "mile9376.com" ascii wide nocase
        $url_take = "/take/dIG1bXo3/" ascii wide
        $url_process = "/process/dIG1bXo3/" ascii wide
        $url_gate_init = "/gate/init/121d2ed8/" ascii wide
        $url_gate_auto = "/gate/auto/121d2ed8/" ascii wide
        $pipe_arch = "ArchPipe_" ascii wide
        $mutex_prefix = "dIG1bXo3-" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            (any of ($flicknr4, $mile9376) and any of ($url_take, $url_process, $url_gate_init, $url_gate_auto)) or
            ($mutex_prefix and any of ($flicknr4, $mile9376)) or
            ($pipe_arch and any of ($url_take, $url_process))
        )
}
