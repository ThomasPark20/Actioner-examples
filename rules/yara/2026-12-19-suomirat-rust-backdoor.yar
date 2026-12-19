rule Malware_SUOMIRAT_Rust_Backdoor
{
    meta:
        description = "Detects SUOMIRAT Rust-based backdoor via build path strings, environment variable names, mutex prefix, and crypto constants (REF1732)"
        author = "Actioner"
        date = "2026-12-19"
        reference = "https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke"
        hash = "2e6d1fbb7b63f4f284931d61a4fe8d7ca796812d14350289e5cab82e9862b48f"
        hash = "8232e7c54717dd64532a0942a2e16d59c9713ba73ad4028922b039527515d0b1"
        severity = "critical"

    strings:
        $build_path = "suomimania" ascii
        $build_path2 = "c2.protocol.v2.rs" ascii
        $mutex_prefix = "suomi_com_guard_" ascii wide
        $env1 = "SUOMI_H" ascii wide
        $env2 = "SUOMI_K" ascii wide
        $env3 = "SUOMI_AGENT" ascii wide
        $env4 = "SUOMI_BROWSER" ascii wide
        $env5 = "SUOMI_WORKER" ascii wide
        $c2_path1 = "/agent/v2/handshake" ascii
        $c2_path2 = "/agent/v2/beacon" ascii
        $c2_path3 = "/agent/v2/task-ack" ascii
        $c2_path4 = "/agent/v2/result" ascii
        $speck_key = { be a2 31 00 36 b9 25 8d de 41 df 42 30 0e e4 ba }
        $speck_ctr = { 3a 96 d5 29 ea 67 bc 69 bc 71 fb fb 50 59 e5 c4 }
        $marker_file = "somedaysomeyear.VON" ascii wide
        $inject_start = "vclimg370" ascii wide
        $inject_end = "vclimg370-end" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        (
            any of ($build_path*) or
            $mutex_prefix or
            (2 of ($env*)) or
            (2 of ($c2_path*)) or
            any of ($speck*) or
            ($marker_file) or
            ($inject_start and $inject_end)
        )
}
