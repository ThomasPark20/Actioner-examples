rule Exploit_Vite_CVE_2026_140097_Havoc_Loader : malware exploit
{
    meta:
        description = "Detects the Rust-compiled Havoc C2 loader (cellbudget.exe) used in CVE-2026-140097 Vite exploitation campaigns, which embeds encrypted shellcode in fake battery chemistry TSV data"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://thehackernews.com/2026/12/hackers-exploit-critical-vite-flaw-to.html"
        tlp = "WHITE"
        severity = "high"

    strings:
        $name = "cellbudget" ascii wide
        $domain = "verify.windows-upgrade.app" ascii wide
        $c2_path = "/api/v1/pods" ascii wide
        $shell_dll = "shell.dll" ascii wide
        $staging_ip = "167.254.242.39" ascii

    condition:
        uint16(0) == 0x5A4D and 3 of them
}
