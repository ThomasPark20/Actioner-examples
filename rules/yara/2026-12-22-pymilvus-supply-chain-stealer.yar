rule pymilvus_supply_chain_stealer
{
    meta:
        description = "Detects the malicious pymilvus 3.0.6 credential stealer payload in Python files"
        author = "Actioner"
        date = "2026-12-22"
        reference = "https://socket.dev/blog/pymilvus-compromise"
        hash = "4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef"

    strings:
        $marker = "Supply chain injection: pymilvus package" ascii
        $c2_ip = "131.162.125.176" ascii
        $c2_path = "/collect" ascii
        $proc_environ = "/proc/1/environ" ascii
        $aws_cred = ".aws/credentials" ascii
        $vault_token = ".vault-token" ascii
        $git_cred = ".git-credentials" ascii

    condition:
        filesize < 500KB and
        ($marker or ($c2_ip and $c2_path)) and
        2 of ($proc_environ, $aws_cred, $vault_token, $git_cred)
}
