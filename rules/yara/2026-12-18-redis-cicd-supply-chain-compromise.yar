rule SupplyChain_Redis_CICD_Secret_Dump_Workflow
{
    meta:
        description = "Detects the malicious GitHub Actions workflow YAML used in the December 2026 Redis CI/CD supply chain attack. Matches on distinctive workflow name, branch pattern, log markers, and secret-dump file naming convention."
        author = "Actioner"
        date = "2026-12-18"
        reference = "https://www.aikido.dev/blog/redis-github-accounts-compromised"
        tlp = "WHITE"
        severity = "critical"

    strings:
        $wf_name = "i27620-secret-audit" ascii
        $branch = "i27620-secret-audit-20261215" ascii
        $dump_file = "i27620-secret-dump-" ascii
        $marker_begin = "I27620B_" ascii
        $marker_end = "I27620E_" ascii
        $secrets_json = "toJSON(secrets)" ascii
        $hex_encode = "od -An -v -tx1" ascii
        $b64_encode = "base64 -w0" ascii
        $commit_msg1 = "i27620 secret audit probe" ascii
        $commit_msg2 = "i27620 secret dump" ascii

    condition:
        filesize < 100KB and
        (
            2 of ($wf_name, $branch, $dump_file, $marker_begin, $marker_end, $commit_msg1, $commit_msg2) or
            ($secrets_json and ($hex_encode or $b64_encode))
        )
}
