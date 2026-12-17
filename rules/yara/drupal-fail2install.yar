rule drupal_fail2install_sqlite_webshell
{
    meta:
        description = "Detects SQLite database files with PHP extension planted via CVE-2026-132165 Fail2Install exploitation"
        author = "Actioner Research"
        date = "2026-12-01"
        reference = "https://www.slcyber.io/research/fail2install-system-limits-pre-auth-rce-drupal"
        cve = "CVE-2026-132165"
        severity = "critical"

    strings:
        $sqlite_header = "SQLite format 3" ascii
        $php_open1 = "<?php" ascii nocase
        $php_open2 = "<?" ascii
        $php_func1 = "system(" ascii nocase
        $php_func2 = "exec(" ascii nocase
        $php_func3 = "passthru(" ascii nocase
        $php_func4 = "shell_exec(" ascii nocase
        $php_func5 = "eval(" ascii nocase
        $php_func6 = "base64_decode(" ascii nocase
        $php_func7 = "assert(" ascii nocase

    condition:
        $sqlite_header at 0 and
        (1 of ($php_open*)) and
        (1 of ($php_func*))
}

rule drupal_fail2install_settings_tamper
{
    meta:
        description = "Detects Drupal settings.php modified to use SQLite driver, potentially indicating CVE-2026-132165 exploitation"
        author = "Actioner Research"
        date = "2026-12-01"
        reference = "https://www.drupal.org/sa-core-2026-017"
        cve = "CVE-2026-132165"
        severity = "high"

    strings:
        $db_driver = "'driver' => 'sqlite'" ascii
        $db_array = "$databases" ascii
        $drupal_hash = "$settings['hash_salt']" ascii

    condition:
        filesize < 100KB and
        $db_driver and
        $db_array and
        $drupal_hash
}
