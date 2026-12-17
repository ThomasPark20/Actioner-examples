rule ExtendThemes_Supply_Chain_Loader_JS
{
    meta:
        description = "Detects the loader.js JavaScript payload used in the ExtendThemes WordPress supply chain attack for C2 check-in, rogue admin creation, fake plugin installation, and credential exfiltration"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/"
        reference2 = "https://gbhackers.com/wordpress-supply-chain/"
        confidence = "high"

    strings:
        $c2_domain = "kiingxross.com" ascii wide
        $loader_path = "/loader.js" ascii wide
        $wp_user_new = "user-new.php" ascii wide
        $wp_nonce = "wpnonce" ascii wide
        $role_admin = "administrator" ascii wide
        $fake_plugin = "wp-object-cache-ext" ascii wide

    condition:
        $c2_domain and 2 of ($wp_user_new, $wp_nonce, $role_admin, $fake_plugin, $loader_path)
}

rule ExtendThemes_Fake_Plugin_WP_Object_Cache_Ext
{
    meta:
        description = "Detects the fake 'WP Object Cache Extension' plugin dropped by the ExtendThemes supply chain attack, containing the cache-rebuild.php web shell for persistent backdoor access"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/"
        confidence = "high"

    strings:
        $plugin_name = "WP Object Cache Extension" ascii wide
        $plugin_author = "CachePress Team" ascii wide
        $plugin_version = "1.1.3" ascii wide
        $backdoor_file = "cache-rebuild.php" ascii wide
        $plugin_slug = "wp-object-cache-ext" ascii wide

    condition:
        3 of them
}

rule ExtendThemes_Poisoned_Notification_Cache
{
    meta:
        description = "Detects poisoned notification feed content cached in WordPress transients or database dumps, containing the kiingxross.com C2 domain and broken-image XSS trigger used in the ExtendThemes supply chain attack"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/"
        confidence = "medium"

    strings:
        $c2_domain = "kiingxross.com" ascii wide
        $xss_img = "src=\"x\"" ascii wide
        $onerror = "onerror" ascii wide
        $transient_kubio = "kubio_remote_notifications" ascii wide
        $transient_mesmerize = "mesmerize_notifications" ascii wide
        $transient_colibri = "colibri-wp_notifications" ascii wide
        $notice_id_1 = "88002" ascii wide
        $notice_id_2 = "88003" ascii wide

    condition:
        $c2_domain and (1 of ($transient_*) or 1 of ($notice_id_*) or ($xss_img and $onerror))
}

rule ExtendThemes_MU_Plugin_Backdoor
{
    meta:
        description = "Detects the must-use plugin backdoor installed by the ExtendThemes supply chain attack that hides rogue administrator accounts from the WordPress Users screen and security scanners"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/"
        confidence = "medium"

    strings:
        $mu_plugins = "mu-plugins" ascii wide
        $pre_user_query = "pre_user_query" ascii wide
        $wp_capabilities = "wp_capabilities" ascii wide
        $administrator = "administrator" ascii wide
        $option_pattern = "_wp_" ascii wide
        $option_suffix = "_hd" ascii wide
        $hide_user = "user_login" ascii wide

    condition:
        $pre_user_query and $wp_capabilities and 2 of ($administrator, $option_pattern, $option_suffix, $hide_user, $mu_plugins)
}
