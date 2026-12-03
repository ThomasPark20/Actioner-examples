rule Malware_NeuralOverride_Python_RAT
{
    meta:
        description = "Detects Neural Override AI-powered Python RAT by distinctive strings found across builds"
        author = "Actioner"
        date = "2026-12-03"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash1 = "7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e"
        hash2 = "e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9"
        hash3 = "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0"
        hash4 = "fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1"
        hash5 = "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d"
        hash6 = "5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657"
        severity = "critical"

    strings:
        $banner1 = "NEURAL OVERRIDE" ascii nocase
        $banner2 = "AI COMMANDER" ascii nocase
        $func1 = "autopilot_loop" ascii
        $func2 = "scada_attack" ascii
        $func3 = "evolve_bot" ascii
        $func4 = "polymorph_virus" ascii
        $func5 = "start_ransomware" ascii
        $func6 = "bypass_av" ascii
        $func7 = "get_chrome_passwords" ascii
        $func8 = "install_persistence" ascii
        $bot1 = "Skibidi_16_bot" ascii
        $bot2 = "7122631458" ascii
        $oper = "5841362765" ascii
        $persist1 = "SystemHelper" ascii
        $persist2 = "SystemHelperPeriodic" ascii
        $ai1 = "openrouter" ascii nocase
        $ai2 = "DialoGPT-medium" ascii

    condition:
        (1 of ($banner*) and 2 of ($func*)) or
        (1 of ($bot*) and 1 of ($func*)) or
        ($oper and 1 of ($func*)) or
        (3 of ($func*) and 1 of ($persist*)) or
        (1 of ($ai*) and 2 of ($func*) and 1 of ($persist*))
}
