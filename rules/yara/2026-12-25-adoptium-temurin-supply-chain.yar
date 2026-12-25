/*
 * YARA rules for Adoptium Temurin 17 Supply Chain Compromise (2026-12-25)
 * Source: /home/user/Actioner-examples/summaries/2026-12-25-adoptium-temurin-supply-chain.md
 */

rule SupplyChain_Adoptium_Temurin_DnslogCallback
{
    meta:
        description = "Detects files containing the dnslog.cn callback URL and probe markers used in the Adoptium Temurin 17 supply chain compromise on 24 Dec 2026"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html"
        tlp = "WHITE"
        severity = "high"

    strings:
        $url1 = "93ymtz.dnslog.cn" ascii wide
        $url2 = "dnslog.cn/probe957" ascii wide
        $path1 = "probe957-cc47de5a0092" ascii wide
        $marker1 = "probe_957_marker" ascii wide
        $probe_branch = "probe957-152420" ascii wide

    condition:
        filesize < 10MB and
        any of them
}

rule SupplyChain_Adoptium_Probe_Workflow_Indicators
{
    meta:
        description = "Detects GitHub Actions workflow files or scripts containing probe identifiers and secret exfiltration patterns used in the Adoptium CI compromise"
        author = "Actioner"
        date = "2026-12-25"
        reference = "https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin"
        tlp = "WHITE"
        severity = "high"

    strings:
        $probe1 = "oidc-az-probe" ascii
        $probe2 = "ci-ops-probe" ascii
        $probe3 = "azure-oidc-net-probe" ascii
        $probe4 = "la-probe-993" ascii
        $probe5 = "probe776" ascii
        $probe6 = "probe881" ascii
        $probe7 = "probe614c" ascii
        $exfil1 = "_ORDS=" ascii
        $exfil2 = "HEXCRED=" ascii
        $exfil3 = "hex cred exfil" ascii
        $commit1 = "018ab4d1555a9d9d90bb39c0cd2af13fd9aeb57b" ascii
        $commit2 = "04da77a6724704f9558889340dc55a3bd1d74e36" ascii

    condition:
        filesize < 5MB and
        2 of them
}
