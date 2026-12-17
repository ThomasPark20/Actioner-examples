rule Redis_SupplyChain_Malicious_Workflow_2026
{
    meta:
        description = "Detects malicious GitHub Actions workflow YAML files used in the December 2026 Redis CI/CD supply chain attack to exfiltrate secrets"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://www.aikido.dev/blog/redis-github-accounts-compromised"

    strings:
        $wf_header = "on:" ascii
        $wf_jobs = "jobs:" ascii
        $secret_env = "${{ secrets." ascii
        $exfil1 = "curl" ascii
        $exfil2 = "wget" ascii
        $exfil3 = "base64" ascii
        $target1 = "AWS_ACCESS_KEY" ascii nocase
        $target2 = "GITHUB_TOKEN" ascii
        $target3 = "CRATES_IO" ascii nocase
        $target4 = "OPENAI" ascii nocase

    condition:
        filesize < 100KB and $wf_header and $wf_jobs and $secret_env and 1 of ($exfil*) and 1 of ($target*)
}
