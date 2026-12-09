rule ExtendThemes_Supply_Chain_Fake_Plugin
{
    meta:
        description = "Detects the fake WP Object Cache Extension plugin or related artifacts from the ExtendThemes supply chain attack"
        author = "Actioner"
        date = "2026-12-09"
        reference = "https://blog.ostorlab.co/kubio-extendthemes-admin-takeover.html"
        severity = "critical"

    strings:
        $fake_plugin_name = "WP Object Cache Extension" ascii wide
        $fake_plugin_author = "CachePress Team" ascii wide
        $fake_plugin_version = "Version: 1.1.3" ascii wide
        $cache_rebuild = "cache-rebuild.php" ascii wide
        $wp_object_cache_ext = "wp-object-cache-ext" ascii wide

    condition:
        any of ($fake_plugin_name, $fake_plugin_author) or
        ($fake_plugin_version and $cache_rebuild) or
        ($wp_object_cache_ext and $cache_rebuild)
}

rule ExtendThemes_Supply_Chain_MustUse_Backdoor
{
    meta:
        description = "Detects the must-use backdoor plugin written by the ExtendThemes supply chain attack using gzinflate and eval patterns"
        author = "Actioner"
        date = "2026-12-09"
        reference = "https://blog.ostorlab.co/kubio-extendthemes-admin-takeover.html"
        severity = "critical"

    strings:
        $gzinflate_eval = /eval\s*\(\s*gzinflate\s*\(/ ascii
        $mu_plugins_path = "mu-plugins" ascii
        $base64_gzinflate = /base64_decode\s*\(.{0,200}gzinflate/ ascii

    condition:
        filesize < 500KB and
        ($gzinflate_eval or $base64_gzinflate) and
        $mu_plugins_path
}

/* revision: removed standalone $c2_loader_path alternative -- /c-assets/ is too generic without the domain */
rule ExtendThemes_Supply_Chain_C2_Domain
{
    meta:
        description = "Detects references to the kiingxross.com C2 domain used in the ExtendThemes supply chain attack"
        author = "Actioner"
        date = "2026-12-09"
        reference = "https://blog.ostorlab.co/kubio-extendthemes-admin-takeover.html"
        severity = "critical"

    strings:
        $c2_domain = "kiingxross.com" ascii wide nocase
        $c2_loader_path = "/c-assets/" ascii wide

    condition:
        $c2_domain or ($c2_loader_path and $c2_domain)
}

/* revision: second alternative now requires $kubio_notif instead of allowing $loader_js alone -- bare notification IDs + loader.js is too broad */
rule ExtendThemes_Supply_Chain_Poisoned_Notification
{
    meta:
        description = "Detects poisoned notification payloads targeting ExtendThemes WordPress plugins with onerror XSS injection"
        author = "Actioner"
        date = "2026-12-09"
        reference = "https://blog.ostorlab.co/kubio-extendthemes-admin-takeover.html"
        severity = "high"

    strings:
        $onerror_script = /onerror\s*=\s*["'].{0,500}kiingxross/ ascii nocase
        $notification_id_1 = "88002" ascii
        $notification_id_2 = "88003" ascii
        $kubio_notif = "kubio_remote_notifications" ascii

    condition:
        $onerror_script or
        (($notification_id_1 or $notification_id_2) and $kubio_notif)
}
