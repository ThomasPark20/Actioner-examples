rule AdalFlow_Persistence_PTH : supply_chain python persistence
{
    meta:
        description = "Detects adalflow backdoor Python startup persistence files (zzzz_adlrt.pth or _adlrt.py)"
        author = "Actioner"
        date = "2026-12-30"
        reference = "https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack"
        tlp = "WHITE"
        severity = "high"

    strings:
        $pth_name = "zzzz_adlrt" ascii
        $adlrt = "_adlrt" ascii
        $import_exec = "import " ascii
        $c2_1 = "absolutelynotmalwaresite" ascii
        $c2_2 = "actlynotmalwaresite" ascii
        $adl_marker = "_adl" ascii

    condition:
        filesize < 500KB and
        (
            ($pth_name and $import_exec) or
            ($adlrt and 1 of ($c2_*)) or
            ($pth_name and $adl_marker)
        )
}
