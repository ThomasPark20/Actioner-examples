import "hash"

rule Malware_SoftwareOK_VmBaseTool_Python_RAT
{
    meta:
        description = "Detects VmBaseTool Python RAT scripts used in the SoftwareOK supply-chain attack. Matches characteristic function names, command dispatch operations, and agent identifiers found in py_client_b2_dll.py and py_client_dsv2.py."
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        tlp = "WHITE"
        severity = "high"

    strings:
        $agent_id1 = "VmBaseTool" ascii
        $agent_id2 = "py_client_b2_dll" ascii
        $agent_id3 = "py_client_dsv2" ascii
        $cmd1 = "terminal.exec" ascii
        $cmd2 = "plugin.exec" ascii
        $cmd3 = "screen.shot" ascii
        $path1 = "DeviceSync" ascii
        $path2 = "DeviceSyncUpdate_b2" ascii
        $net1 = "9876" ascii
        $net2 = "/ws" ascii

    condition:
        filesize < 500KB and
        (
            (1 of ($agent_id*) and 2 of ($cmd*)) or
            (2 of ($agent_id*) and 1 of ($path*)) or
            ($agent_id1 and 1 of ($cmd*) and 1 of ($net*))
        )
}

rule Malware_SoftwareOK_KKKD_Native_Backdoor
{
    meta:
        description = "Detects the native backdoor component (winhost.exe / backgroundTask.exe) from the SoftwareOK supply-chain attack. Matches the KKKD plugin framework strings and characteristic export/command patterns."
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash = "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c"
        tlp = "WHITE"
        severity = "high"

    strings:
        $kkkd1 = "KKKD.PluginHost" ascii wide
        $kkkd2 = "__KKKD_PUBIP__" ascii wide
        $kkkd3 = "master#plugin-" ascii wide
        $arg1 = "--plugin-host" ascii wide
        $arg2 = "--pipe" ascii wide
        $export1 = "Plugin_Execute" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        (
            (2 of ($kkkd*)) or
            ($kkkd1 and 1 of ($arg*)) or
            ($export1 and 1 of ($kkkd*))
        )
}

rule Malware_SoftwareOK_Trojanized_Installer_Hashes
{
    meta:
        description = "Detects known trojanized SoftwareOK installers and associated payload/backdoor binaries by SHA256 hash."
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        tlp = "WHITE"
        severity = "critical"

    condition:
        // Trojanized Q-Dir installers (10)
        hash.sha256(0, filesize) == "434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8" or
        hash.sha256(0, filesize) == "8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48" or
        hash.sha256(0, filesize) == "cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a" or
        hash.sha256(0, filesize) == "d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a" or
        hash.sha256(0, filesize) == "7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d" or
        hash.sha256(0, filesize) == "1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0" or
        hash.sha256(0, filesize) == "c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422" or
        hash.sha256(0, filesize) == "551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d" or
        hash.sha256(0, filesize) == "7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48" or
        hash.sha256(0, filesize) == "b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84" or
        // Trojanized DesktopOK installers (8)
        hash.sha256(0, filesize) == "ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3" or
        hash.sha256(0, filesize) == "c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90" or
        hash.sha256(0, filesize) == "f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec" or
        hash.sha256(0, filesize) == "8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04" or
        hash.sha256(0, filesize) == "5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a" or
        hash.sha256(0, filesize) == "bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99" or
        hash.sha256(0, filesize) == "393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83" or
        hash.sha256(0, filesize) == "ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2" or
        // Payloads and backdoors (10)
        hash.sha256(0, filesize) == "1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d" or
        hash.sha256(0, filesize) == "b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924" or
        hash.sha256(0, filesize) == "ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6" or
        hash.sha256(0, filesize) == "2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55" or
        hash.sha256(0, filesize) == "2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c" or
        hash.sha256(0, filesize) == "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c" or
        hash.sha256(0, filesize) == "be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44" or
        hash.sha256(0, filesize) == "7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c" or
        hash.sha256(0, filesize) == "efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1" or
        hash.sha256(0, filesize) == "4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535"
}
