rule SoftwareOK_DeviceSync_PythonRAT_Agent {
    meta:
        description = "Detects DeviceSync / VmBaseTool Python RAT agent scripts and configuration artifacts from the SoftwareOK supply chain attack"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash1 = "2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c"
    strings:
        $agent1 = "py_client_b2_dll.py" ascii wide
        $agent2 = "py_client_dsv2.py" ascii wide
        $version = "VmBaseTool" ascii wide
        $plugin_marker = "__KKKD_PUBIP__" ascii wide
        $path1 = "DeviceSync\\b2" ascii wide
        $path2 = "DeviceSync\\b2\\py39" ascii wide
        $task = "MicrosoftEdge_dcntel" ascii wide
        $runkey = "DeviceSyncUpdate_b2" ascii wide
    condition:
        3 of ($agent*, $version, $plugin_marker, $path*, $task, $runkey)
}

rule SoftwareOK_NativeBackdoor_Loader {
    meta:
        description = "Detects native backdoor loaders (winhost.exe, backgroundTask.exe) from the SoftwareOK supply chain attack that map PE images in memory and execute plugins"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash1 = "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c"
        hash2 = "be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44"
        hash3 = "7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c"
    strings:
        $kkkd1 = "KKKD.PluginHost" ascii wide
        $kkkd2 = "Plugin_Execute" ascii wide
        $pipe_arg = "--pipe" ascii
        $plugin_arg = "--plugin-host" ascii
        $loader1 = "VirtualAlloc" ascii
        $loader2 = "VirtualProtect" ascii
    condition:
        uint16(0) == 0x5A4D and
        (
            (2 of ($kkkd*, $pipe_arg, $plugin_arg)) or
            (1 of ($kkkd*) and all of ($loader*))
        )
}

rule SoftwareOK_Trojanized_Installer {
    meta:
        description = "Detects trojanized Q-Dir or DesktopOK installers that stage the DeviceSync Python RAT"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        reference2 = "https://asec.ahnlab.com/en/96827/"
    strings:
        $url1 = "mail.c1a2.top" ascii wide
        $url2 = "dsv2_py39_agent" ascii wide
        $url3 = "/dl/7zr.exe" ascii wide
        $legit1 = "Q-Dir" ascii wide
        $legit2 = "DesktopOK" ascii wide
        $staging = "DeviceSync" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        (1 of ($url*)) and
        (1 of ($legit*) or $staging)
}
