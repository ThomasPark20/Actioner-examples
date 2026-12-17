rule SupplyChain_Bex_Stage3_Exfil_Workflow
{
    meta:
        description = "Detects the secret-dumping GitHub Actions workflow files from Stage 3 of the bex-co/bex supply chain attack, which encode secrets in .HEX, .REV, and .DOT formats"
        author = "Actioner"
        date = "2026-12-16"
        reference = "https://www.stepsecurity.io/blog/bex-co-bex-compromise"
        severity = "critical"

    strings:
        $hex_encode = ".HEX=" ascii
        $rev_encode = ".REV=" ascii
        $dot_encode = ".DOT=" ascii
        $marker174 = "I174_" ascii
        $marker180 = "I180_" ascii
        $begin = "_BEGIN" ascii
        $end = "_END" ascii
        $xxd = "xxd -p" ascii
        $rev_cmd = "| rev" ascii
        $toJSON = "toJSON(secrets)" ascii

    condition:
        filesize < 1MB and
        (
            (2 of ($hex_encode, $rev_encode, $dot_encode) and ($marker174 or $marker180)) or
            ($toJSON and 1 of ($hex_encode, $rev_encode, $dot_encode)) or
            (($xxd and $rev_cmd) and ($begin and $end))
        )
}
