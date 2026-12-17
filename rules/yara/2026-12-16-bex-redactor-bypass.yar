rule SupplyChain_Bex_Redactor_Bypass
{
    meta:
        description = "Detects the log redactor bypass added to public_log.py in the bex-co/bex supply chain attack, which passes EXFILB64:: lines through unredacted"
        author = "Actioner"
        date = "2026-12-16"
        reference = "https://www.stepsecurity.io/blog/bex-co-bex-compromise"
        severity = "critical"

    strings:
        $bypass_check = "EXFILB64::" ascii
        $redactor_ref = "redactor.redact" ascii
        $add_mask = "::add-mask::" ascii
        $public_log = "public_log" ascii

    condition:
        filesize < 100KB and
        $bypass_check and $redactor_ref and
        ($add_mask or $public_log)
}
