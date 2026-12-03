rule Malware_SoftwareOK_VmBaseTool_RAT
{
    meta:
        description = "Detects artifacts associated with the VmBaseTool Python RAT deployed in the SoftwareOK supply chain attack, including distinctive script names and KKKD plugin framework strings"
        author = "Actioner"
        date = "2026-12-03"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        severity = "critical"

    strings:
        $script1 = "py_client_b2_dll" ascii wide
        $script2 = "py_client_dsv2" ascii wide
        $rat_name = "VmBaseTool" ascii wide
        $rat_ver = "5.17.6" ascii wide
        $plugin1 = "KKKD.PluginHost" ascii wide
        $plugin2 = "__KKKD_PUBIP__" ascii wide
        $plugin3 = "Plugin_Execute" ascii wide
        $plugin4 = "plugin-1001" ascii wide
        $plugin5 = "master#plugin-1009" ascii wide
        $task = "MicrosoftEdge_dcntel" ascii wide
        $regval = "DeviceSyncUpdate_b2" ascii wide
        $c2_domain = "c1a2.top" ascii wide

    condition:
        (uint16(0) == 0x5A4D or $script1 or $script2) and
        (3 of them)
}

rule Malware_SoftwareOK_Trojanized_Installer
{
    meta:
        description = "Detects trojanized Q-Dir or DesktopOK installers based on known SHA256 hashes from the SoftwareOK supply chain attack"
        author = "Actioner"
        date = "2026-12-03"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/"
        hash = "434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8"
        severity = "critical"

    strings:
        $qdir1 = "Q-Dir_Installer" ascii wide
        $qdir2 = "Q-Dir_Autoupdate" ascii wide
        $dok = "DesktopOK" ascii wide
        $dl_url = "mail.c1a2.top" ascii wide
        $archive = "dsv2_py39_agent" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 50MB and
        1 of ($qdir*, $dok) and
        1 of ($dl_url, $archive)
}
