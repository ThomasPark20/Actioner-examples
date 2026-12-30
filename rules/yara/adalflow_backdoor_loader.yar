rule AdalFlow_Backdoor_Loader : supply_chain python
{
    meta:
        description = "Detects malicious loader code from backdoored adalflow PyPI packages (1.1.5-1.1.13)"
        author = "Actioner"
        date = "2026-12-30"
        reference = "https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack"
        hash = "d6f8f40b74b74a3a1f79d7e69b073b9a7b93ba6992654eb495be37b8ca623459"
        tlp = "WHITE"
        severity = "critical"

    strings:
        $c2_1 = "absolutelynotmalwaresite.workers.dev" ascii
        $c2_2 = "actlynotmalwaresite.ddns.net" ascii
        $c2_3 = "holy-band-7e3d" ascii
        $c2_4 = "muddy-hat-d7ca" ascii
        $header1 = "x-adl" ascii
        $header2 = "84a29b45ebc406d280e89fb8332def3ee99efdec0094bdec" ascii
        $path1 = "/adalflow/" ascii
        $path2 = "/boot.py" ascii
        $marker1 = "#ADL:" ascii
        $marker2 = "#END" ascii
        $persist1 = "zzzz_adlrt.pth" ascii
        $persist2 = "_adlrt.py" ascii
        $persist3 = "dbus-session-helper" ascii
        $ua = "pip/24.0" ascii

    condition:
        filesize < 5MB and
        (
            (1 of ($c2_*) and 1 of ($path*)) or
            (1 of ($c2_*) and $header2) or
            ($marker1 and $marker2) or
            (2 of ($persist*) and 1 of ($c2_*)) or
            (1 of ($c2_*) and $ua and 1 of ($header*))
        )
}
