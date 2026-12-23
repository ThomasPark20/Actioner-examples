// QuickFetch Supply Chain Card Skimmer - YARA Detection Rules
// Author: Actioner | Date: 2026-12-23 | Version: 1.0 FINAL
// Reference: https://sansec.io/research/quickfetch-supply-chain-attacks

rule Skimmer_QuickFetch_Loader_Strings
{
    meta:
        description = "Detects QuickFetch JavaScript card skimmer loader via characteristic code markers (quickfetch, KghRtc, scopeCovers, /_cf/ice, /_cf/rel)"
        author = "Actioner"
        date = "2026-12-23"
        reference = "https://sansec.io/research/quickfetch-supply-chain-attacks"
        severity = "high"

    strings:
        $loader_name = "quickfetch" ascii nocase
        $rtc_marker = "KghRtc" ascii
        $scope = "scopeCovers" ascii
        $domain_check = "domain_not_allowed" ascii
        $cf_ice = "/_cf/ice" ascii
        $cf_rel = "/_cf/rel" ascii
        $ccrtc = "CcrtcClient" ascii
        $pay_gw1 = "/pay/gateway/oob" ascii
        $pay_gw2 = "/pay/gateway/api" ascii

    condition:
        filesize < 5MB and
        (
            ($loader_name and 1 of ($rtc_marker, $scope, $domain_check, $cf_ice, $cf_rel)) or
            ($ccrtc and 1 of ($cf_ice, $cf_rel, $pay_gw1, $pay_gw2)) or
            (3 of them)
        )
}

rule Skimmer_QuickFetch_RSA_Key_Fingerprint
{
    meta:
        description = "Detects files containing the SHA-256 fingerprint of the fixed RSA public key used by the QuickFetch card skimmer for encrypting stolen payment data"
        author = "Actioner"
        date = "2026-12-23"
        reference = "https://sansec.io/research/quickfetch-supply-chain-attacks"
        hash = "789dbf42834d7ec7a8a103be4e59830778ec925cebafdb5e911ee067634466b3"
        severity = "critical"

    strings:
        $rsa_fp = "789dbf42834d7ec7a8a103be4e59830778ec925cebafdb5e911ee067634466b3" ascii nocase

    condition:
        filesize < 5MB and $rsa_fp
}

rule Skimmer_QuickFetch_Infoca_JS
{
    meta:
        description = "Detects the QuickFetch infoca.js skimmer payload identified in the ArrowPOS supply chain compromise by code markers (filename + loader strings)"
        author = "Actioner"
        date = "2026-12-23"
        reference = "https://www.reflectiz.com/blog/arrowpos-supply-chain-skimmer/"
        hash = "cbf83a358bbeb72422dc1ea6ef99a32447228db6264cc4701f53d72be18e072d"
        severity = "medium"

    strings:
        $infoca = "infoca.js" ascii
        $quickfetch = "quickfetch" ascii nocase
        $kghrtc = "KghRtc" ascii

    condition:
        filesize < 5MB and
        ($infoca and ($quickfetch or $kghrtc))
}
