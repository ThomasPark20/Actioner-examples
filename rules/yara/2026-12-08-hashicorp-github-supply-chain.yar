rule HashiCorp_Supply_Chain_Malicious_Go_Test
{
    meta:
        description = "Detects malicious Go test files matching patterns from the HashiCorp GitHub supply chain attack (December 2026). The attacker planted Go test files named zz_probe_*_test.go that harvested CI secrets on execution."
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk"

    strings:
        $probe_func = "TestProbe" ascii
        $zz_prefix = "zz_probe_" ascii
        $secrets_json = "toJSON(secrets)" ascii
        $actions_token = "ACTIONS_ID_TOKEN_REQUEST_URL" ascii
        $marker = "PROBE6404B" ascii
        $signore = "SIGNORE_CLIENT" ascii
        $hashi_release = "HC_RELEASES_KEY" ascii
        $webhook = "webhook.site" ascii
        $lhr = "lhr.life" ascii

    condition:
        filesize < 50KB and
        (
            ($probe_func and $zz_prefix) or
            ($marker) or
            (2 of ($signore, $hashi_release, $actions_token)) or
            (($secrets_json or $actions_token) and ($webhook or $lhr))
        )
}
