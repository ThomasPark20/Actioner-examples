rule Malware_Tarantula_Stealer_Stage2
{
    meta:
        description = "Detects Tarantula Stealer second-stage native PE via Portuguese status strings, staging directory patterns, mutex name, and exfil archive name"
        author = "Actioner"
        date = "2026-12-31"
        reference = "https://threatmon.io/tarantula-stealer-malware-analysis/"
        hash = "e75d8d0636777aaf6be7d1e278941880a321e1190b451162e508ad29190f7b74"
        severity = "high"
        tlp = "WHITE"

    strings:
        $pt1 = "abortando" ascii
        $pt2 = "gravados" ascii
        $pt3 = "nenhuma sessao" ascii
        $pt4 = "enviando" ascii
        $pt5 = "fim" ascii fullword

        $stg1 = "eni_dump_" ascii
        $stg2 = "elysian_tmp_" ascii

        $mtx = "ChromeKeyBrowserDump" ascii

        $exfil = "tarantula.zip" ascii
        $api = "/api/ingest" ascii

        $net1 = "ip-api.com" ascii
        $net2 = "api.ipify.org" ascii
        $net3 = "/users/@me" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 1MB and filesize < 10MB and
        (
            (3 of ($pt*) and 1 of ($stg*)) or
            ($mtx and $exfil and 1 of ($net*)) or
            (2 of ($pt*) and $mtx and $api)
        )
}
