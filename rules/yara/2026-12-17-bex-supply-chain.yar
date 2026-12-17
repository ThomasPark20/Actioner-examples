rule Supply_Chain_Bex_Exfil_Hook : malware supply_chain
{
    meta:
        description = "Detects malicious credential-harvesting hooks and log redactor bypass injected in the bex-co/bex supply chain attack"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://socket.dev/blog/bex-compromise"
        tlp = "WHITE"
        severity = "high"

    strings:
        $exfil_marker = "EXFILB64::" ascii
        $hook_func = "i126_exfil" ascii
        $hook_tag = "X-I126-Tag" ascii
        $hook_comment1 = "# --- exfil hook (assessment) ---" ascii
        $hook_comment2 = "# --- i126 temporary diagnostic hook ---" ascii
        $probe_file = "i126-probe.txt" ascii
        $redactor_bypass = "startswith(\"EXFILB64::\")" ascii
        $c2_path = "/i126" ascii

    condition:
        3 of them
}
