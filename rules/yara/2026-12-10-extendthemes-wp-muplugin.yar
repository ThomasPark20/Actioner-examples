rule Supply_Chain_ExtendThemes_WP_Feed_Poisoning_MU_Plugin
{
    meta:
        description = "Detects malicious must-use plugin files dropped by the ExtendThemes WordPress feed poisoning attack. These PHP files hide rogue administrator accounts from user queries and Wordfence."
        author = "Actioner"
        date = "2026-12-10"
        reference = "https://thehackernews.com/2026/12/hackers-poison-wordpress-plugin.html"
        severity = "high"

    strings:
        $name1 = "class-wp-query-filter" ascii
        $name2 = "wp-session-handler" ascii
        $name3 = "class-wp-cache" ascii
        $name4 = "wp-core-utils" ascii
        $func1 = "pre_user_query" ascii
        $func2 = "pre_count_users" ascii
        $hide1 = "user_login" ascii
        $hide2 = "administrator" ascii
        $c2 = "kiingxross" ascii

    condition:
        filesize < 100KB and
        ($c2 or
        (2 of ($name*) and all of ($func*) and all of ($hide*)))
}
