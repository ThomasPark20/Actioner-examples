rule G_Bootkit_FLASHHILL_1 {
   meta:
      author = "Actioner"
      description = "Detects FLASHHILL bootkit targeting Citrix NetScaler FreeBSD boot loader"
      reference = "https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework"
      date = "2026-12-11"
   strings:
      $s_bootstrap = "FreeBSD/x86 bootstrap loader\x00" ascii
      $c_xor_loop = { BA 14 00 00 00 89 C8 89 D6 31 D2 F7 F6 8A 44 15 ?? 30 04 19 41 3B 4D ?? 75 ?? }
      $c_orchestrator = { 55 89 E5 56 53 8B 75 08 8B 5D 0C 53 56 E8 ?? ?? ?? ?? 53 56 E8 ?? ?? ?? ?? 53 56 E8 ?? ?? ?? ?? 53 56 E8 ?? ?? ?? ?? 83 C4 20 89 5D 0C 89 75 08 8D 65 F8 5B 5E C9 E9 ?? ?? ?? ?? }
      $c_tar_patch = { 55 89 E5 57 56 53 83 EC ?? C6 45 F0 ?? C6 45 F1 ?? C6 45 F2 ?? C6 45 F3 ?? 8D 7D ?? BE ?? ?? ?? ?? FC B9 ?? 00 00 00 F3 A5 A4 6A 04 8D 45 F0 50 E8 ?? ?? ?? ?? 6A ?? 8D 45 ?? 50 E8 ?? ?? ?? ?? }
      $c_httpd_filesmatch = { 55 89 E5 57 56 53 83 EC ?? 8D 7D ?? BE ?? ?? ?? ?? FC A5 A5 A5 A5 66 A5 A4 8D 7D ?? BE ?? ?? ?? ?? A5 A5 A5 A5 66 A5 C6 45 F1 ?? C6 45 F2 ?? C6 45 F3 ?? 6A 13 8D 45 ?? 50 E8 ?? ?? ?? ?? 6A 12 8D 45 ?? 50 E8 ?? ?? ?? ?? 6A 03 8D 45 F1 50 E8 ?? ?? ?? ?? }
      $c_httpd_phpflag = { 55 89 E5 57 56 53 83 EC ?? 8D 7D ?? BE ?? ?? ?? ?? FC A5 A5 A5 A5 66 A5 A4 C6 45 F1 ?? C6 45 F2 ?? C6 45 F3 ?? 6A 13 8D 5D ?? 53 E8 ?? ?? ?? ?? 6A 03 8D 45 F1 50 E8 ?? ?? ?? ?? }
   condition:
      filesize < 1MB
      and (uint32(0) == 0x0086010B and uint32(0x2002) == 0x01585442)
      and $s_bootstrap
      and $c_xor_loop
      and 3 of ($c_orchestrator, $c_tar_patch, $c_httpd_*)
}

rule G_Archiver_SMOKEHILL_3 {
    meta:
        author = "Actioner"
        description = "Detects SMOKEHILL trojanized bsdtar used to persist FLASHHILL across firmware upgrades"
    strings:
        $xor_fn = { 85 f6 7e ?? 89 f6 31 c9 49 b8 cd cc cc cc cc cc cc cc 48 89 c8 49 f7 e0 48 c1 ea 02 48 83 e2 fc 48 8d 04 92 48 f7 d8 8a 84 01 [4] 30 04 0f 48 ff c1 48 39 ce 75 ?? }
        $xor_inline = { ( c6 45 ?? ?? | c6 85 [4] ?? ) b9 01 00 00 00 be [4] 48 bf cd cc cc cc cc cc cc cc 48 89 c8 48 f7 e7 48 c1 ea 02 48 83 e2 fc 48 8d 04 92 48 f7 d8 8a 04 06 30 [2-6] 48 ff c1 48 ff c6 48 83 f9 ?? }
        $bsdtar_usage = "-c Create  -r Add/Replace  -t List  -u Update  -x Extract" ascii
        $bsdtar_sym = "archive_read_extract2" ascii fullword
        $imp_system = { 00 73 79 73 74 65 6d 00 }
        $imp_strstr = { 00 73 74 72 73 74 72 00 }
        $plain_tgz = "bootloader.tgz" ascii
        $plain_bak = "/flash/boot/loader.bak" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 5MB
        and 1 of ($bsdtar_*) and (any of ($xor_*) or (all of ($imp_*) and any of ($plain_*)))
}

rule G_APT_Backdoor_WINDHILL_1 {
    meta:
        author = "Actioner"
        description = "Detects WINDHILL Apache module backdoor used by PLUME CASTLE"
    strings:
        $api_filter = "ap_register_input_filter" ascii fullword
        $api_handler = "ap_hook_handler" ascii fullword
        $api_popen = "popen" ascii fullword
        $s_filter = "cache_auth" ascii fullword
        $s_popen_err = "popen err" ascii fullword
        $s_themes = "/logon/themes/" ascii
        $s_mod = "authnx_module" ascii fullword
        $k_rc4_1 = "QKabcdeDg12L" ascii fullword
        $k_rc4_2 = "123123123123" ascii fullword
        $c_magic = { 48 8B 45 ?? 48 83 C0 20 BA 10 00 00 00 48 8D 35 [4] 48 89 C7 E8 [4] 85 C0 }
        $c_rc4_use = { BE ?? 00 00 00 48 8D 3D [4] E8 [4] 8B 55 ?? 48 8B 45 ?? 89 D6 48 89 C7 E8 }
    condition:
        uint32(0) == 0x464c457f and uint16(0x10) == 3 and filesize < 2MB
        and all of ($api_*) and ((any of ($k_rc4_*) and 1 of ($s_*)) or 3 of ($s_*) or (all of ($c_*) and 1 of ($s_*)))
}

rule G_Credtheft_PEATWIRE_1 {
    meta:
        author = "Actioner"
        description = "Detects PEATWIRE SharePoint MachineKey stealer"
    strings:
        $s1 = "get_Headers" ascii wide
        $s2 = "get_ValidationKey" ascii wide
        $s3 = "get_DecryptionKey" ascii wide
        $s4 = "system.web/machineKey" ascii wide
        $s5 = "SPRequestGuid" ascii wide
        $s6 = "request-id" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of ($s*)
}

rule G_Credtheft_PEATWIRE_2 {
    meta:
        author = "Actioner"
        description = "Detects PEATWIRE variant with hardcoded encryption keys"
    strings:
        $str1 = "~/_layouts/15/SignOut.aspx" ascii wide
        $str2 = "~/_layouts/15/errorv15.master" ascii wide
        $str3 = "signout_pagetitle_15" ascii wide
        $str4 = "function _spBodyOnLoad()" ascii wide
        $str5 = "Microsoft.SharePoint.WebControls" ascii wide
        $key1 = "xSnffF4OXMGl"
        $key2 = "j3xb7CTvPXAB"
    condition:
        (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550)
        and all of ($str*) and any of ($key*)
}

rule G_Hunting_Framework_COLDSTART_1 {
    meta:
        author = "Actioner"
        description = "Detects COLDSTART in-memory .NET post-exploitation framework core"
    strings:
        $s1 = "HttpContext" fullword
        $s2 = "HttpCookie" fullword
        $s3 = "HttpResponse" fullword
        $s4 = "HttpRuntime" fullword
        $s5 = "AppendCookie" fullword
        $s6 = "get_Response" fullword
        $s7 = "get_Cache" fullword
        $s8 = "get_Current" fullword
        $s9 = "CacheDependency" fullword
        $s10 = "TimeSpan" fullword
        $s11 = "FromHours" fullword
        $s12 = "System.Web.Caching" fullword
        $s13 = "Base64"
    condition:
        filesize < 100KB and uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
        and uint32(uint32(0x3c)+0xe8+(((uint16(uint32(0x3C)+0x18)-0x010B)>>8)*0x10)) > 0
        and uint32(uint32(0x3c)+0xec+(((uint16(uint32(0x3C)+0x18)-0x010B)>>8)*0x10)) == 72
        and all of them
}

rule G_Backdoor_COLDSTART_ICE_1 {
    meta:
        author = "Actioner"
        description = "Detects COLDSTART ICE C2 router module"
    strings:
        $c_transform = { 5A 20 ?? ?? ?? ?? 66 58 65 65 20 ?? ?? ?? ?? 5A }
        $c_dynamic_emit = { 73 A1 00 00 0A 13 ?? [0-100] 6F A3 00 00 0A }
        $o1 = "CouncilorUnpertainingTelchinesNoncondescendingly" ascii
        $o2 = "FilthifyingHypothenuseWinterkillingProrogator" ascii
        $o3 = "ExauthorizeImmeasurabilitySymbology" ascii
        $o4 = "StalactitedLocomobileUnhelmetedTautaug" ascii
        $o5 = "PseudoarticulationCopaibic" ascii
        $o6 = "OvariotomistSpanNonrepentantSoredia" ascii
        $o7 = "TentilyEmbassiateUrethroprostaticHomozygosity" ascii
        $m1 = "ConfectingMetastannic" ascii
        $m2 = "CorymbedGrovellerUnpowdered" ascii
        $m3 = "SyncEventExecutionStep" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 300KB
        and (any of ($c_*)) and (2 of ($o*)) and (any of ($m*))
}
