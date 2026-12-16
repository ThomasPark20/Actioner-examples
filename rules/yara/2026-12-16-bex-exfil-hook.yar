rule SupplyChain_Bex_Exfil_Hook
{
    meta:
        description = "Detects the exfiltration hook code used in the bex-co/bex supply chain attack, including the i126_exfil function and EXFILB64 log marker"
        author = "Actioner"
        date = "2026-12-16"
        reference = "https://www.stepsecurity.io/blog/bex-co-bex-compromise"
        severity = "critical"

    strings:
        $func = "i126_exfil" ascii
        $marker = "EXFILB64::" ascii
        $hook_comment1 = "# --- i126 temporary diagnostic hook ---" ascii
        $hook_comment2 = "# --- exfil hook (assessment) ---" ascii
        $pyexfil = "PYEXFIL" ascii
        $dest = "109.238.87.4" ascii
        $port = "46001" ascii
        $header = "X-I126-Tag" ascii

    condition:
        filesize < 500KB and
        (
            ($func and $dest) or
            ($marker and 2 of ($hook_comment1, $hook_comment2, $pyexfil)) or
            ($dest and $port and $header)
        )
}
