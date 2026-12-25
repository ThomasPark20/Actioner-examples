// Lazarus Group BLINDINGCAN Rewrite - YARA Detection Rules
// Generated: 2026-12-25
// Source: https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
// 5 rules total

import "pe"

rule APT_Lazarus_BLINDINGCAN_NewGen_Backdoor
{
    meta:
        description = "Detects Lazarus Group BLINDINGCAN new generation backdoor via hardcoded encryption keys, campaign markers, and distinctive strings"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "78b8e4f228e7742d5f944de97025cdbd20f1294e50def820715048d552e5c123"
        hash2 = "2405ae61e0ade76b5054ff91f4d609c50476ae4597da371496bca5572fd3b466"
        tlp = "WHITE"
        severity = "critical"

    strings:
        $chacha_session_key = "CeOu21OF24qC1e0MpN2Y51i4t6Y10kfC" ascii
        $chacha_config_key = "xdeh1t0c4SI8h0oYqY3wE7I598Ges8QX" ascii
        $rc4_key = "1OF24qC1" ascii
        $campaign_marker = "g9nr7xi5gh1P0DcY" ascii
        $campaign_id = "29OU2AS1VEelqUxJ" ascii
        $session_fmt = "29OU2AS1VEelqUxJ_%08x" ascii
        $c2_path = "/main.php" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        3 of them
}

rule APT_Lazarus_BLINDINGCAN_Proxy_Loader
{
    meta:
        description = "Detects BLINDINGCAN proxy loader DLLs via the distinctive ChaCha20 decryption key used to unpack the payload"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "b0589ba662ed62472e8f27a72ee2b7ef0ec093a484b389687f14bf314a6227b4"
        tlp = "WHITE"
        severity = "high"

    strings:
        $loader_key = "I will be success in my work.NR" ascii
        $dotnet_dll = "dotnet.dll" ascii fullword
        $eutil_inf = "eutil.inf" ascii fullword

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        $loader_key and
        1 of ($dotnet_dll, $eutil_inf)
}

rule APT_Lazarus_BLINDINGCAN_Keylogger_Plugin
{
    meta:
        description = "Detects BLINDINGCAN keylogger/clipboard capture plugin via output filenames and RC4 key"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "5b2657c7274f5dd9713dc00bda902bfa81b55496c28f800034ee000d102df5f3"
        tlp = "WHITE"
        severity = "high"

    strings:
        $rc4_key = "1OF24qC1" ascii
        $keylog_file = "ThumbCaches.db" ascii wide
        $clip_file = "ClipCaches.db" ascii wide
        $config_path = "IconCaches.ini" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        $rc4_key and
        2 of ($keylog_file, $clip_file, $config_path)
}

rule APT_Lazarus_BLINDINGCAN_AppBound_Tool
{
    meta:
        description = "Detects BLINDINGCAN custom App-Bound encryption key extraction tool targeting Chrome and Edge browsers"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "bc183e2088c4a3874c4048463dc5f6bda91399a6ad958eea3de5ccff49a9541a"
        tlp = "WHITE"
        severity = "high"

    strings:
        $abk_chrome = "abk_chrome.txt" ascii wide
        $abk_edge = "abk_edge.txt" ascii wide
        $appb_prefix = "APPB" ascii
        $chrome_clsid = "708860E0-F641-4611-8895-7D867DD3675B" ascii wide nocase
        $edge_clsid = "1FCBE96C-1697-43AF-9140-2897C7C69767" ascii wide nocase
        $app_bound_key = "app_bound_encrypted_key" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        (
            ($abk_chrome and $abk_edge) or
            (2 of ($chrome_clsid, $edge_clsid, $appb_prefix, $app_bound_key) and 1 of ($abk_chrome, $abk_edge))
        )
}

rule APT_Lazarus_BLINDINGCAN_Stager
{
    meta:
        description = "Detects BLINDINGCAN service-hosted stager via NLS config file naming pattern and campaign identifiers"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain"
        hash = "5138d7c4a5cd2e934a098bc89af05c77878a73ccc8caf21e2415a81d15eb70a6"
        tlp = "WHITE"
        severity = "critical"

    strings:
        $nls1 = "C_27098.NLS" ascii wide
        $nls2 = "C_27099.NLS" ascii wide
        $nls3 = "C_27100.NLS" ascii wide
        $nls4 = "C_27101.NLS" ascii wide
        $nls5 = "C_27102.NLS" ascii wide
        $campaign_id = "29OU2AS1VEelqUxJ" ascii
        $chacha_key = "CeOu21OF24qC1e0MpN2Y51i4t6Y10kfC" ascii
        $svc_display = "Microsoft Diagnostics Toolset" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        (3 of ($nls*) or ($campaign_id and 1 of ($chacha_key, $svc_display)))
}
