rule Malware_NeuralOverride_RAT_Strings
{
    meta:
        description = "Detects Neural Override AI-powered Python RAT by distinctive strings found in source and compiled builds"
        author = "Actioner"
        date = "2026-12-15"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash = "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0"
        severity = "critical"

    strings:
        $title1 = "NEURAL OVERRIDE" ascii wide nocase
        $title2 = "neural_override" ascii wide
        $title3 = "AI COMMANDER PLUS" ascii wide nocase
        $title4 = "AUTO DEPENDENCY MANAGER" ascii wide nocase

        $func1 = "autopilot_loop" ascii
        $func2 = "scada_attack" ascii
        $func3 = "scada_commander" ascii
        $func4 = "grid_attack" ascii
        $func5 = "evolve_bot" ascii
        $func6 = "start_ransomware" ascii
        $func7 = "bypass_av" ascii
        $func8 = "polymorph_virus" ascii

        $persist1 = "SystemHelper" ascii wide
        $persist2 = "SystemHelper_backup" ascii wide

        $tg_bot = "Skibidi_16_bot" ascii wide
        $tg_chat = "5841362765" ascii
        $tg_botid = "7122631458" ascii

        $openrouter = "openrouter" ascii wide nocase

    condition:
        filesize < 250MB and
        (
            (1 of ($title*) and 2 of ($func*)) or
            (1 of ($title*) and 1 of ($tg_*)) or
            ($tg_bot and 2 of ($func*)) or
            (3 of ($func*) and 1 of ($persist*) and $openrouter)
        )
}
