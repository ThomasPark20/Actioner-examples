rule DarkSword_iOS_ExploitKit_RCE_Loader
{
    meta:
        description = "Detects DarkSword iOS exploit kit RCE loader JavaScript containing exploit chain function names and tag strings used during WebContent JIT exploitation"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://www.iverify.com/blog/darksword-ios-exploit-kit-explained"
        reference2 = "https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain"
        severity = "critical"
        campaign = "DarkSword/Coruna"

    strings:
        $tag1 = "DarkSword-WIFI-DUMP" ascii wide
        $tag2 = "DarkSword-WIFI-DUMP-SECURITYD" ascii wide
        $func1 = "MigFilterBypass" ascii wide
        $func2 = "the_oob_object" ascii wide
        $func3 = "early_kread64" ascii wide
        $func4 = "kdump" ascii wide
        $path1 = "rce_loader.js" ascii wide
        $path2 = "rce_worker_" ascii wide
        $path3 = "rce_module" ascii wide
        $path4 = "sbx0_main" ascii wide
        $path5 = "sbx1_main" ascii wide
        $path6 = "pe_main.js" ascii wide

    condition:
        filesize < 5MB and
        (
            any of ($tag*) or
            2 of ($func*) or
            (any of ($func*) and any of ($path*)) or
            3 of ($path*)
        )
}

rule DarkSword_iOS_ExploitKit_BeaconShim
{
    meta:
        description = "Detects DarkSword beacon-shim.js that hooks fetch and XMLHttpRequest for covert data exfiltration to shapelie.com"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://www.iverify.com/blog/darksword-ios-exploit-kit-explained"
        severity = "critical"
        campaign = "DarkSword/Coruna"

    strings:
        $hook1 = "beacon-shim" ascii wide
        $hook2 = "XMLHttpRequest" ascii wide
        $hook3 = "fetch" ascii wide
        $exfil1 = "shapelie.com" ascii wide
        $exfil2 = "/stats" ascii wide
        $exfil3 = "8882" ascii wide
        $exfil4 = "8881" ascii wide

    condition:
        filesize < 2MB and
        (
            ($hook1 and any of ($exfil*)) or
            ($hook1 and $hook2 and $hook3 and any of ($exfil*))
        )
}

rule DarkSword_iOS_ExploitKit_Infrastructure
{
    meta:
        description = "Detects JavaScript or HTML referencing DarkSword exploit infrastructure domains (cdncounter.net for delivery, shapelie.com for exfiltration)"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://www.iverify.com/blog/darksword-ios-exploit-kit-explained"
        severity = "critical"
        campaign = "DarkSword/Coruna"

    strings:
        $domain1 = "cdncounter.net" ascii wide
        $domain2 = "shapelie.com" ascii wide
        $sub1 = "static.cdncounter.net" ascii wide
        $sub2 = "sqwas.shapelie.com" ascii wide
        $iframe = "allow-scripts allow-same-origin" ascii wide
        $keyword1 = "weifile" ascii wide
        $keyword2 = "/channel/" ascii wide

    condition:
        filesize < 10MB and
        (
            ($domain1 and $domain2) or
            any of ($sub*) or
            ($domain1 and $iframe) or
            ($domain1 and any of ($keyword*))
        )
}

rule DarkSword_iOS_ExploitKit_SandboxEscape
{
    meta:
        description = "Detects DarkSword sandbox escape and kernel privilege escalation JavaScript modules containing ANGLE OOB write and AppleM2ScalerCSCDriver COW exploit patterns"
        author = "Actioner"
        date = "2026-12-24"
        reference = "https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain"
        severity = "critical"
        campaign = "DarkSword/Coruna"

    strings:
        $chain = "[CHAIN]" ascii wide
        $main = "[MAIN]" ascii wide
        $driver = "[DRIVER-NEWTHREAD]" ascii wide
        $mig = "[MIG_FILTER_BYPASS]" ascii wide
        $offsets = "[OFFSETS]" ascii wide
        $taskrop = "[TASKROP]" ascii wide
        $task = "[TASK]" ascii wide
        $func1 = "MigFilterBypass" ascii wide
        $func2 = "the_oob_object" ascii wide
        $func3 = "early_kread64" ascii wide

    condition:
        filesize < 5MB and
        (
            (any of ($driver, $mig, $taskrop) and 2 of ($chain, $main, $offsets, $task)) or
            (any of ($chain, $main, $driver, $mig) and any of ($func*))
        )
}
