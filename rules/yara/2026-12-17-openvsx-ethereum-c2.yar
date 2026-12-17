rule Supply_Chain_OpenVSX_Solidity_Ethereum_C2 : malware supply_chain
{
    meta:
        description = "Detects malicious Open VSX Solidity extensions using Ethereum smart contracts for C2 and JPEG steganography for payload delivery"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        hash = "c14a969fb2a07d76a88c8a258a989928680c7fed85472726137d9f00fe7a9c5e"
        tlp = "WHITE"
        severity = "high"

    strings:
        $contract = "0xf8a900Db50b3331be6B768bA460BB59f3E40C344" ascii wide
        $domain = "vault88x.secure-efficient2.su" ascii wide
        $payload_name = "MSI_121350.png" ascii wide
        $fiber = "Fiber.Program" ascii wide
        $marker_start = "IN-" ascii
        $marker_end = "-in1" ascii
        $solidity_path = "\\Users\\Public\\solidity\\solidity-compiler.js" ascii wide
        $autoUpdate = "autoUpdate.js" ascii
        $wordlist = "wordlist.js" ascii

    condition:
        2 of them
}

rule Supply_Chain_OpenVSX_Go_Implant : malware supply_chain
{
    meta:
        description = "Detects Go-based implants dropped by malicious Open VSX Solidity extensions on macOS and Linux"
        author = "Actioner"
        date = "2026-12-17"
        reference = "https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/"
        hash = "80d2672e2599732d3c0ae2a4cd0d1e3fe4d555a60273ce33feb99db3f34d250f"
        tlp = "WHITE"
        severity = "high"

    strings:
        $path_mac = "/.solidity/" ascii
        $path_lin = "/.solidity/" ascii
        $go_build = "go.buildid" ascii
        $contract = "0xf8a900Db50b3331be6B768bA460BB59f3E40C344" ascii

    condition:
        (uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF) and
        $go_build and $contract and ($path_mac or $path_lin)
}
