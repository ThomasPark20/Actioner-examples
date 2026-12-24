rule pyxcp_supply_chain_windows_pe_payload
{
    meta:
        description = "Detects the Windows PE payload dropped by the malicious pyxcp 0.31.x supply chain attack (pyxcp-tcg.exe)"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://socket.dev/blog/pyxcp-compromise"
        hash = "acebd909a7cdc6d7de86522ba34866af2c2d45c2b99d87bec9bee9205192b002"
        severity = "critical"

    strings:
        $mz = "MZ"
        $c2_domain = "deployreport.io" ascii wide
        $c2_dl = "dl.deployreport.io" ascii wide
        $c2_ex = "ex.deployreport.io" ascii wide
        $c2_beacon = "beacon.deployreport.io" ascii wide
        $url_updates = "/updates/win64/latest" ascii wide
        $killswitch = "PYXCP_TIMING_STUB" ascii wide
    condition:
        $mz at 0 and
        filesize < 200KB and
        (
            2 of ($c2_domain, $c2_dl, $c2_ex, $c2_beacon) or
            ($c2_domain and $url_updates) or
            ($killswitch and 1 of ($c2_domain, $c2_dl, $c2_ex, $c2_beacon))
        )
}

rule pyxcp_supply_chain_linux_dropper
{
    meta:
        description = "Detects the Linux stage dropper or pip-http-cache binary deployed by the malicious pyxcp 0.31.x supply chain attack"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/"
        hash_ucx = "a8d400fce073cf570b3224f672fcbded5f9204547fe6e2b70fd2f14f5a820f04"
        hash_stage3 = "44957f7be908f8c284bfe7506052d2625eccceb1a1dbca6ac92743567b629fbd"
        severity = "critical"

    strings:
        $elf = { 7F 45 4C 46 }
        $c2_domain = "deployreport.io" ascii
        $c2_dl = "dl.deployreport.io" ascii
        $c2_ex = "ex.deployreport.io" ascii
        $c2_beacon = "beacon.deployreport.io" ascii
        $url_linux = "/updates/linux64/latest" ascii
        $killswitch = "PYXCP_TIMING_STUB" ascii
        $masq_name = "pip-http-cache" ascii
        $systemd_unit = "pip-cache-upd" ascii

    condition:
        $elf at 0 and
        (
            2 of ($c2_domain, $c2_dl, $c2_ex, $c2_beacon) or
            ($c2_domain and $url_linux) or
            ($killswitch and 1 of ($c2_domain, $c2_dl, $c2_ex, $c2_beacon)) or
            ($masq_name and $systemd_unit and $c2_domain)
        )
}

rule pyxcp_supply_chain_python_loader
{
    meta:
        description = "Detects the malicious Python loader code injected into pyxcp 0.31.x packages that downloads and executes credential-stealing payloads"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://www.endorlabs.com/learn/pyxcp-0-31-1-a-hijacked-maintainer-account-turned-a-signed-pypi-release-into-an-import-time-dropper"
        hash_sdist = "11df2bfc74b56f80d4ac7cd252d9e33b2804a4343c97406e51383ca618851117"
        severity = "critical"

    strings:
        $deployreport = "deployreport.io" ascii
        $pyxcp_tcg_bin = "pyxcp-tcg.bin" ascii
        $pyxcp_tcg_exe = "pyxcp-tcg.exe" ascii
        $killswitch = "PYXCP_TIMING_STUB" ascii
        $pip_http_cache = "pip-http-cache" ascii
        $pip_cache_upd = "pip-cache-upd" ascii
        $stash_http_v2 = "pip/http-v2" ascii

    condition:
        filesize < 2MB and
        $deployreport and
        (
            ($pyxcp_tcg_bin or $pyxcp_tcg_exe) or
            ($killswitch and ($pip_http_cache or $pip_cache_upd)) or
            ($stash_http_v2 and $pip_http_cache)
        )
}
