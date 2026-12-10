rule Supply_Chain_ExtendThemes_WP_Feed_Poisoning_JS_Loader
{
    meta:
        description = "Detects the malicious JavaScript loader served from kiingxross.com in the ExtendThemes feed poisoning attack."
        author = "Actioner"
        date = "2026-12-10"
        reference = "https://thehackernews.com/2026/12/hackers-poison-wordpress-plugin.html"
        severity = "high"

    strings:
        $c2_domain = "kiingxross.com" ascii wide
        $loader_path = "/c-assets/loader.js" ascii wide
        $wp_api1 = "/wp-json/wp/v2/users" ascii
        $wp_api2 = "administrator" ascii
        $wp_api3 = "X-WP-Nonce" ascii

    condition:
        filesize < 1MB and
        ($c2_domain or $loader_path) and
        2 of ($wp_api*)
}
