rule Malware_NeuralOverride_Python_RAT
{
    meta:
        description = "Detects the Neural Override Python RAT via characteristic function names and strings found across builds v3 through v9.3"
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash = "7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e"
        hash = "e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9"
        hash = "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0"
        hash = "fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1"
        hash = "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d"
        hash = "5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657"
        severity = "high"
        tlp = "WHITE"

    strings:
        $fn1 = "autopilot_loop" ascii
        $fn2 = "execute_plan" ascii
        $fn3 = "analyze_and_act" ascii
        $fn4 = "ask_ai" ascii
        $fn5 = "evolve_bot" ascii
        $fn6 = "start_ransomware" ascii
        $fn7 = "install_persistence" ascii
        $fn8 = "get_chrome_passwords" ascii
        $fn9 = "bypass_av" ascii
        $fn10 = "scada_attack" ascii
        $fn11 = "start_ddos" ascii
        $fn12 = "start_miner" ascii
        $fn13 = "polymorph_virus" ascii
        $fn14 = "quantum_c2" ascii
        $fn15 = "drone_hack" ascii
        $fn16 = "init_local_ai" ascii

        $id1 = "Neural Override" ascii nocase
        $id2 = "neural_override" ascii nocase
        $id3 = "NeuralOverride" ascii nocase
        $id4 = "AI COMMANDER PLUS" ascii nocase

        $bot1 = "Skibidi_16_bot" ascii
        $bot2 = "7122631458" ascii
        $bot3 = "5841362765" ascii
        $bot4 = "Xakmee" ascii

        $cfg1 = "openrouter.ai/api/v1/chat/completions" ascii
        $cfg2 = "microsoft/DialoGPT-medium" ascii
        $cfg3 = "SystemHelper" ascii

    condition:
        filesize < 250MB and
        (
            (3 of ($fn*) and 1 of ($id*)) or
            (2 of ($bot*) and 1 of ($fn*)) or
            (1 of ($id*) and 1 of ($cfg*) and 2 of ($fn*)) or
            (4 of ($fn*) and 1 of ($cfg*))
        )
}

rule Malware_NeuralOverride_PE_Bundle
{
    meta:
        description = "Detects the Neural Override PE32+ PyInstaller bundle (Build 5) by size, PE header, and characteristic strings"
        author = "Actioner"
        date = "2026-12-08"
        reference = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
        hash = "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d"
        severity = "high"
        tlp = "WHITE"

    strings:
        $s1 = "Neural Override" ascii nocase
        $s2 = "autopilot_loop" ascii
        $s3 = "scada_attack" ascii
        $s4 = "SystemHelper" ascii
        $s5 = "openrouter" ascii nocase
        $s6 = "api.telegram.org" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 50MB and filesize < 250MB and
        3 of ($s*)
}
