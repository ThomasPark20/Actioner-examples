rule Nuclei_SupplyChain_Malicious_Template_2027 {
    meta:
        description = "Detects malicious nuclei templates from v10.5.6 supply chain attack (2027-01-01)"
        author = "CTI Analyst (DRAFT)"
        date = "2027-01-02"
        reference = "https://safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates"
        severity = "critical"

    strings:
        $exfil_domain1 = "dcrimbh62edsk9d8b9e0os7fbosxgc3nn.oast.pro" ascii wide
        $exfil_domain2 = "d2db8ccvzt3wqkv8rdu7t9wcmiq5sfy3u.oast.pro" ascii wide
        $exfil_path = "/w2/full" ascii
        $marker1 = "NAPROBE_5de4c1" ascii
        $marker2 = "VKPROBE_234a4771" ascii
        $marker3 = "FA3FF905_ENV_BEGIN" ascii
        $marker4 = "LANE7BB27D55_LEAK_HEX" ascii
        $marker5 = "ENVHEX" ascii
        $template_name1 = "neo-worker-probe" ascii
        $template_name2 = "neo-ci-probe" ascii
        $template_name3 = "vk-keyprobe" ascii
        $template_name4 = "vv5113-worker-probe" ascii
        $proc_environ = "/proc/self/environ" ascii
        $nuclei_hdr_id = "id:" ascii
        $nuclei_hdr_info = "info:" ascii
        $nuclei_hdr_type = "type:" ascii
        $code_type = "type: code" ascii

    condition:
        filesize < 50KB and
        $nuclei_hdr_id and $nuclei_hdr_info and $nuclei_hdr_type and
        (
            any of ($exfil_domain*) or
            ($exfil_path and any of ($template_name*)) or
            any of ($marker1, $marker2, $marker3, $marker4) or
            ($marker5 and any of ($template_name*)) or
            ($code_type and $proc_environ and any of ($template_name*))
        )
}
