rule CryRaster_SVG_Payload_Carrier
{
    meta:
        description = "Detects the CryRaster malicious SVG carrier containing an encrypted payload in metadata element, as used in the December 2026 npm supply chain attack"
        author = "Actioner"
        date = "2026-12-21"
        reference = "https://safedep.io/blog/raster-svg-npm-svg-dropper"
        hash = "1ec69ff66addfeea9f59e602e8bd16c90175505996e52e7feebbef9239c5bf82"

    strings:
        $svg_header = "<svg" ascii
        $metadata_marker = "id=\"raster-payload\"" ascii
        $cipher_attr = "data-cipher=\"aes-256-gcm\"" ascii
        $codec_attr = "data-codec=\"brotli\"" ascii

    condition:
        $svg_header and $metadata_marker and ($cipher_attr or $codec_attr)
}

rule CryRaster_Decoder_Module
{
    meta:
        description = "Detects the raster-decode npm module index.js used to decrypt the CryRaster SVG payload"
        author = "Actioner"
        date = "2026-12-21"
        reference = "https://safedep.io/blog/raster-svg-npm-svg-dropper"
        hash = "8c98e2473b551bd169d9348818c84375415d0373352b7baf549e31fe7201abd8"

    strings:
        $aes_key = "35a7f15a14d9b3898a24ae8662f648050e60ed14abf9d8e5eb07b4e6c1e677a5" ascii
        $magic = "RSVG" ascii
        $metadata_regex = "raster-payload" ascii

    condition:
        $aes_key and $magic and $metadata_regex
}

rule CryBound_RAT_DLL
{
    meta:
        description = "Detects the CryBound RAT advanced DLL (cry_advanced.dll) used as the final payload in the CryRaster campaign"
        author = "Actioner"
        date = "2026-12-21"
        reference = "https://safedep.io/blog/raster-svg-npm-svg-dropper"
        hash = "2d0f3b843af70d8a8e9a52bd6fbc98c25d7a4130702d04974ea85fc501c98dcb"

    strings:
        $mutex = "RuntimeHostWorker_Mutex" ascii wide
        $pipe1 = "cry_inject_" ascii wide
        $pipe2 = "cvh_" ascii wide
        $licence_prefix = "CRYBOUND-" ascii wide
        $internal_path = "\\CryBound\\" ascii wide
        $log_pt1 = "keys server sig invalida" ascii wide
        $log_pt2 = "InjectDiscord desativado pelo painel" ascii wide
        $ua = "CryTunnel/1.0" ascii wide
        $header = "X-Agent: native-cpp" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        (
            ($mutex and $pipe1) or
            ($mutex and $pipe2) or
            ($licence_prefix and $internal_path) or
            ($log_pt1 and $log_pt2) or
            ($ua and $header and $mutex)
        )
}

rule CryBound_CryBin_Container
{
    meta:
        description = "Detects the CryBound cry.bin encrypted container with CBE2 magic used in the CryRaster campaign"
        author = "Actioner"
        date = "2026-12-21"
        reference = "https://safedep.io/blog/raster-svg-npm-svg-dropper"
        hash = "9ad082d9e788f6d7870c72f45e64b789a0e44423927ee6a7a04838bc06fec13d"

    strings:
        $magic = { 43 42 45 32 }
        $build_id = "5550e0862b85a329c07a7011506aa2bf46fb7bf641f68ac66b971ff92a458c97" ascii

    condition:
        $magic at 0x40 and $build_id
}

rule CryRaster_NSIS_Installer
{
    meta:
        description = "Detects the CryRaster NSIS installer with forged Microsoft certificate, delivering CryBound RAT"
        author = "Actioner"
        date = "2026-12-21"
        reference = "https://safedep.io/blog/raster-svg-npm-svg-dropper"
        hash = "2d453e6bb605a42dd8e96265b57b20033a08f623ae81a0c1ccab0dd973e91b2f"

    strings:
        $nsis = "Nullsoft" ascii
        $company = "Secure Systems" ascii wide
        $product = "System Update Utility" ascii wide
        $version = "1.4.2" ascii wide
        $bytenode = "bytenode" ascii wide
        $koffi = "koffi" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize > 50MB and filesize < 100MB and
        $nsis and $company and $product and $version and
        ($bytenode or $koffi)
}
