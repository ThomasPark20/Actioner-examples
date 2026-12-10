rule SupplyChain_HashiCorp_CICD_Probe_Workflow
{
    meta:
        description = "Detects malicious GitHub Actions workflow files used in the HashiCorp CI/CD credential theft on 5 December 2026. These workflows dumped repository secrets via toJSON(secrets) and exfiltrated them to attacker infrastructure."
        author = "Actioner"
        date = "2026-12-10"
        reference = "https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk"
        severity = "critical"
        hash = "b591500bf67c50c3699c9cb840693777bb212fcd77bca7f5278d29459978c9e6"
        hash2 = "c2948afbe9ea1037ee61fbef22095a2a5d98b1bfde2cf826261db8b599df35a3"
        hash3 = "3cf8fcbb7b6c5dbe56d8a34915cc402506cb28a7823a8dd265c753edbe07c5fb"
        hash4 = "03ad5657d38feeaa62075396454a4bef50c7cbfb1d6b20f91304add5914fe4c5"
        hash5 = "9b5f9250957e8d8c49fc464b744898abf1c864f612adc8e7ab634d0109cf7ec3"

    strings:
        $workflow_marker1 = "probe6404" ascii nocase
        $workflow_marker2 = "probe-6223" ascii nocase
        $workflow_marker3 = "probe-6518" ascii nocase
        $workflow_marker4 = "probe-6858" ascii nocase
        $workflow_marker5 = "ci-exfil-17396" ascii nocase
        $secret_dump = "toJSON(secrets)" ascii
        $exfil_ip = "32.197.127.15" ascii
        $tunnel1 = "7feffc3d6d4b50.app.lhr.life" ascii
        $tunnel2 = "196135808be492.app.lhr.life" ascii
        $oidc_audience = "ci-vault.hashicorp.services" ascii
        $log_marker = "PROBE6404B" ascii

    condition:
        filesize < 50KB and
        (2 of ($workflow_marker*) or
         ($secret_dump and ($exfil_ip or 1 of ($tunnel*))) or
         ($log_marker and 1 of ($workflow_marker*)) or
         ($oidc_audience and $secret_dump))
}

rule SupplyChain_HashiCorp_CICD_GoTest_Exfil
{
    meta:
        description = "Detects malicious Go test files used in the HashiCorp CI/CD attack. These files collected the CI environment and exfiltrated secrets when test binaries executed."
        author = "Actioner"
        date = "2026-12-10"
        reference = "https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk"
        severity = "high"

    strings:
        $probe_test = "zz_probe_" ascii
        $probe_path1 = "internal/provider/zz_probe" ascii
        $probe_path2 = "internal/providersdkv2/zz_probe" ascii
        $oidc_file = "/home/runner/work/_temp/" ascii
        $env_collect = "os.Environ()" ascii
        $http_post = "http.Post" ascii

    condition:
        filesize < 100KB and
        (1 of ($probe_path*) or
         ($probe_test and $env_collect and $http_post) or
         ($oidc_file and $env_collect))
}
