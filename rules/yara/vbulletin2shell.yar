/*
  YARA rule: CVE-2026-137330 vBulletin2Shell - Serialized PHP Exploit Payload
  Detects serialized PHP object payloads associated with CVE-2026-137330,
  including the GuzzleHttp gadget chain classes used in the deserialization
  attack and the ATTACH=CONFIG BBCode trigger.
*/

rule CVE_2026_137330_vBulletin2Shell_Exploit_Payload
{
    meta:
        description = "Detects serialized PHP object payloads associated with CVE-2026-137330 vBulletin2Shell exploit, including the GuzzleHttp gadget chain classes used in the deserialization attack"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://duartecsantos.github.io/posts/vbulletin2shell/, https://thehackernews.com/2026/12/critical-vbulletin-flaw-gets-public.html"
        cve = "CVE-2026-137330"
        tlp = "TLP:CLEAR"
        severity = "critical"

    strings:
        // Gadget chain class names in serialized PHP format
        $gadget1 = "GuzzleHttp\\Cookie\\FileCookieJar" ascii wide
        $gadget2 = "GuzzleHttp\\Psr7\\PumpStream" ascii wide
        $gadget3 = "GuzzleHttp\\HandlerStack" ascii wide
        $gadget4 = "vB_Mail_Transport_PhpMailer_Smtp" ascii wide

        // PHP serialized object markers with Guzzle classes
        $serial1 = /O:\d+:"GuzzleHttp/ ascii
        $serial2 = /s:\d+:"GuzzleHttp\\/ ascii

        // Exploit BBCode trigger
        $bbcode = "[ATTACH=CONFIG]" ascii nocase

    condition:
        (2 of ($gadget*)) or
        (1 of ($serial*) and $bbcode) or
        ($bbcode and 1 of ($gadget*))
}

rule CVE_2026_137330_vBulletin2Shell_Network_Capture
{
    meta:
        description = "Detects CVE-2026-137330 vBulletin2Shell exploit traffic in PCAP or HTTP log files, matching the POST to contententry_editor with serialized PHP objects"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://duartecsantos.github.io/posts/vbulletin2shell/"
        cve = "CVE-2026-137330"
        tlp = "TLP:CLEAR"
        severity = "critical"

    strings:
        $endpoint = "/ajax/render/contententry_editor" ascii
        $routestring = "routestring=ajax/render/contententry_editor" ascii nocase
        $method = "POST " ascii
        $param1 = "conversation[attachments]" ascii
        $param2 = "conversation[rawtext]" ascii
        $param3 = "[ATTACH=CONFIG]" ascii nocase
        $gadget = "GuzzleHttp" ascii

    condition:
        ($method and ($endpoint or $routestring)) and
        (1 of ($param*) or $gadget)
}
