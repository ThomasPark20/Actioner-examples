rule openvsx_solidity_extension_js_loader
{
    meta:
        description = "Detects the malicious Open VSX Solidity extension loader (extension.js / autoUpdate.js) that resolves child_process.exec via SHA-256 hashing and contacts Ethereum for C2."
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        severity = "high"
    strings:
        $eth_addr = "0xf8a900Db50b3331be6B768bA460BB59f3E40C344" ascii wide nocase
        $fn_autoupdate = "autoUpdate" ascii
        $fn_compiler = "compiler.js" ascii
        $fn_wordlist = "wordlist.js" ascii
        $sha256_resolve = "createHash" ascii
        $child_proc = "child_process" ascii
        $solidity_drop = "solidity-compiler" ascii
    condition:
        filesize < 5MB and ($eth_addr or (3 of ($fn_*, $sha256_resolve, $child_proc, $solidity_drop)))
}

rule openvsx_solidity_fiber_program_dll
{
    meta:
        description = "Detects Fiber.Program.dll, the in-memory .NET Trojan delivered by the malicious Open VSX Solidity extension campaign via steganographic JPEG payload."
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        hash = "c14a969fb2a07d76a88c8a258a989928680c7fed85472726137d9f00fe7a9c5e"
        severity = "critical"
    strings:
        $dotnet_marker = "Fiber.Program" ascii wide
        $main_entry = "Fiber.Program.Main" ascii wide
        $appdomain = "AppDomain" ascii wide
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $dotnet_marker and ($main_entry or $appdomain)
}

rule openvsx_solidity_stego_jpeg_payload
{
    meta:
        description = "Detects JPEG files containing the steganographic payload markers IN- and -in1 used by the malicious Open VSX Solidity extension campaign to hide a .NET Trojan inside image data."
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        hash = "60d54e63622e49921750f1720ed2e1ab52fe12e37412b5a4bf8e7d85defdef11"
        severity = "high"
    strings:
        $jpeg_header = { FF D8 FF }
        $marker_start = "IN-" ascii
        $marker_end = "-in1" ascii
    condition:
        $jpeg_header at 0 and $marker_start and $marker_end and filesize > 1MB
}

rule openvsx_solidity_go_implant
{
    meta:
        description = "Detects the Go-based implant dropped by malicious Open VSX Solidity extensions on macOS and Linux. Byte-identical matches to SleepyDuck implants were observed by Unit 42."
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        severity = "high"
    strings:
        $go_build = "go.buildid" ascii
        $solidity_path = ".solidity" ascii
        $hash1 = { 80 d2 67 2e 25 99 73 2d 3c 0a e2 a4 cd 0d 1e 3f }
    condition:
        uint32(0) == 0x464c457f and $go_build and ($solidity_path or $hash1)
}

rule openvsx_solidity_compiler_jscript
{
    meta:
        description = "Detects the obfuscated JScript file (compiler.js / solidity-compiler.js) used for Windows persistence and Ethereum C2 resolution in the Open VSX Solidity campaign."
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        severity = "high"
    strings:
        $eth_contract = "f8a900Db50b3331be6B768bA460BB59f3E40C344" ascii nocase
        $vault_domain = "vault88x" ascii nocase
        $secure_domain = "secure-efficient2" ascii nocase
        $su_tld = ".su" ascii
        $wscript = "WScript" ascii
        $xmlhttp = "XMLHTTP" ascii
    condition:
        filesize < 3MB and ($eth_contract or ($vault_domain and $su_tld) or ($secure_domain and $su_tld)) and ($wscript or $xmlhttp)
}
