rule Supply_Chain_Ansible_Galaxy_Malicious_Collection
{
    meta:
        description = "Detects malicious Ansible Galaxy collections from the December 2026 breach (exfilpoc/exfilprobe family) by matching distinctive payload strings found in doc fragments and modules"
        author = "Actioner"
        date = "2026-12-29"
        reference = "https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure"
        severity = "high"
        tlp = "WHITE"

    strings:
        $frag1 = "pwnfrag.py" ascii
        $frag2 = "pwnfrag-db9-done" ascii
        $mod1 = "exfilpoc" ascii
        $mod2 = "exfilprobe" ascii
        $ansible_marker = "ANSIBLE_METADATA" ascii
        $galaxy_marker = "galaxy.yml" ascii

    condition:
        filesize < 5MB and
        (
            ($frag1 and 1 of ($mod*)) or
            ($frag2) or
            (2 of ($mod*) and 1 of ($frag*)) or
            ($frag1 and ($ansible_marker or $galaxy_marker))
        )
}
