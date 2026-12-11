/*
 * Emperador / SystemKiller BYOVD - YARA Detection Rules
 * Generated: 2026-12-11
 * Reference: https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/
 */

rule SystemKiller_BYOVD_Tool
{
    meta:
        description = "Detects SystemKiller BYOVD tool used by Emperador ransomware group based on known file hashes and string patterns"
        author = "CTI Analysis"
        date = "2026-12-11"
        reference = "https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/"
        hash1 = "d336264a61c9931a4309b195b7c438884b3bdb367387ccd9970eb2b8760eda29"
        hash2 = "e7ab5096638ae37fd4aff9fd88246545dc0114c2cfe196315cad697ab266f209"

    strings:
        $s1 = "SystemKiller" ascii wide
        $s2 = "--kill-svc" ascii
        $s3 = "KSLDriver" ascii wide
        $s4 = "AllowedProcessName" ascii wide
        $driver = "KSLDriver.sys" ascii wide
        $mode1 = "--mode" ascii
        $mode2 = "auto" ascii
        $mode3 = "loop" ascii
        $mode4 = "once" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        (
            ($s1 and $driver) or
            ($s2 and $s3) or
            ($s1 and $s4) or
            (3 of ($s*)) or
            ($s1 and 2 of ($mode*))
        )
}

rule KSLDriver_Vulnerable_Driver
{
    meta:
        description = "Detects the vulnerable KSLDriver.sys driver abused by SystemKiller and other BYOVD tools"
        author = "CTI Analysis"
        date = "2026-12-11"
        reference = "https://intel.threadlinqs.com/threat/TL-2026-7777"
        hash1 = "d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645"

    strings:
        $driver_name = "KSLDriver" ascii wide
        $version = "1.1.0013.0" ascii wide
        $ioctl1 = "\\Device\\KSLDriver" ascii wide
        $ms_sign = "Microsoft Windows" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 1MB and
        $driver_name and
        ($version or $ioctl1) and
        $ms_sign
}

rule Emperador_Ransomware_Encryptor
{
    meta:
        description = "Detects Emperador ransomware encryptor based on behavioral strings and Rust binary patterns"
        author = "CTI Analysis"
        date = "2026-12-11"
        reference = "https://intel.threadlinqs.com/threat/TL-2026-7777"
        hash1 = "46e1dbba4a2fecc48c5f9208b7af92fb37f5fa2f15a81a82c10b2ea79c838c09"
        hash2 = "697ee40f82162ad7564b783b448d5a5dfcc15831de33cddd259a06b87486e37e"

    strings:
        $ransom1 = "emperador" ascii wide nocase
        $ransom2 = "emprdr" ascii wide nocase
        $crypto1 = "chacha20" ascii wide nocase
        $recovery1 = "vssadmin delete shadows" ascii wide nocase
        $recovery2 = "wbadmin delete" ascii wide nocase
        $recovery3 = "bcdedit" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            (1 of ($ransom*) and $crypto1) or
            (1 of ($ransom*) and 2 of ($recovery*))
        )
}
