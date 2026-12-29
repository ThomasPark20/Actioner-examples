rule Vuln_ByteDance_MCP_HTTP_Server_Default_Bind_CVE_2026_81735
{
    meta:
        description = "Detects vulnerable ByteDance mcp-http-server code with default bind to all interfaces (::) and no authentication, as seen in CVE-2026-81735"
        author = "Actioner"
        date = "2026-12-29"
        reference = "https://pluto.security/blog/cvss-10-in-bytedance/"
        severity = "critical"
        tlp = "WHITE"

    strings:
        $bind_vuln1 = "host || '::'" ascii
        $bind_vuln2 = "host || \"::\"" ascii
        $bind_vuln3 = "HOST = host || '::'" ascii
        $bind_vuln4 = "HOST = host || \"::\"" ascii
        $endpoint_mcp = "/mcp" ascii
        $endpoint_sse = "/sse" ascii
        $transport1 = "StreamableHTTPServerTransport" ascii
        $transport2 = "SSEServerTransport" ascii
        $exec_func = "child_process" ascii
        $tool_name1 = "run_command" ascii
        $tool_name2 = "run_script" ascii

    condition:
        filesize < 1MB and
        any of ($bind_vuln*) and
        any of ($endpoint*) and
        (any of ($transport*) or any of ($exec_func, $tool_name1, $tool_name2))
}

rule Vuln_ByteDance_MCP_Server_Commands_Package
{
    meta:
        description = "Detects the vulnerable @agent-infra/mcp-server-commands npm package associated with CVE-2026-81735"
        author = "Actioner"
        date = "2026-12-29"
        reference = "https://pluto.security/blog/cvss-10-in-bytedance/"
        severity = "high"
        tlp = "WHITE"

    strings:
        $pkg_name = "@agent-infra/mcp-server-commands" ascii
        $tool1 = "run_command" ascii
        $tool2 = "run_script" ascii
        $exec = "child_process" ascii

    condition:
        filesize < 500KB and
        $pkg_name and
        ($tool1 or $tool2) and
        $exec
}
