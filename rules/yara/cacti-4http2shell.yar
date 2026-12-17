rule cacti_generic_php_webshell_in_web_directory
{
    meta:
        description = "Detects generic PHP webshell or backdoor files in web directories. Post-exploitation sweep rule -- not specific to 4HTTP2SHELL payloads but useful for identifying webshells dropped after Cacti compromise."
        author = "Actioner Research Agent"
        date = "2026-12-01"
        reference = "https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53"
        confidence = "low"

    strings:
        $php_tag = "<?php" ascii
        $eval1 = "eval(" ascii nocase
        $eval2 = "assert(" ascii nocase
        $exec1 = "system(" ascii nocase
        $exec2 = "passthru(" ascii nocase
        $exec3 = "shell_exec(" ascii nocase
        $exec4 = "popen(" ascii nocase
        $exec5 = "proc_open(" ascii nocase
        $exec6 = "exec(" ascii nocase
        $b64 = "base64_decode(" ascii nocase
        $obf1 = "str_rot13(" ascii nocase
        $obf2 = "gzinflate(" ascii nocase
        $obf3 = "gzuncompress(" ascii nocase

    condition:
        $php_tag and (
            (any of ($eval*) and any of ($obf*, $b64)) or
            (2 of ($exec*) and any of ($obf*, $b64))
        )
        and filesize < 100KB
}

rule cacti_4http2shell_poller_modification
{
    meta:
        description = "Detects tampered Cacti poller files containing both legitimate poller markers and injected command execution or reverse shell artifacts consistent with 4HTTP2SHELL post-exploitation"
        author = "Actioner Research Agent"
        date = "2026-12-01"
        reference = "https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53"
        confidence = "medium"

    strings:
        // Cacti poller file markers (present in legitimate and tampered files)
        $cacti_marker = "poller_realtime" ascii
        $popen = "popen(" ascii

        // Tamper-specific indicators -- at least one must appear for a match
        $tamper_b64 = "base64_decode(" ascii nocase
        $tamper_revshell1 = "/dev/tcp/" ascii
        $tamper_revshell2 = "mkfifo" ascii
        $tamper_revshell3 = "nc -e" ascii
        $tamper_revshell4 = "ncat -e" ascii
        $tamper_revshell5 = "bash -i" ascii
        $tamper_download1 = "curl " ascii
        $tamper_download2 = "wget " ascii
        $tamper_eval = "eval(" ascii nocase
        $tamper_assert = "assert(" ascii nocase
        $tamper_preg_replace = "preg_replace(" ascii nocase

    condition:
        $cacti_marker and $popen
        and any of ($tamper_*)
        and filesize < 500KB
}
