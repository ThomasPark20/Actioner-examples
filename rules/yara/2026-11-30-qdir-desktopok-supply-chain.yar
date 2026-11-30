rule Supply_Chain_QDir_DesktopOK_Python_RAT
{
    meta:
        description = "Detects Q-Dir/DesktopOK supply-chain Python RAT via distinctive strings: script name, install path, scheduled task"
        author = "Actioner"
        date = "2026-11-30"
        reference = "https://asec.ahnlab.com/en/96827/"
        severity = "high"

    strings:
        $rat_script = "py_client_dsv2" ascii wide nocase
        $archive = "dsv2_py39_agent" ascii wide nocase
        $task_name = "MicrosoftEdge_dcntel" ascii wide
        $install_path = "DeviceSync\\b2" ascii wide nocase
        $c2_domain = "c1a2.top" ascii wide nocase
        $c2_ip = "8.210.69.51" ascii wide
        $update_exe = "Q-Dir_AutoUpdate" ascii wide

    condition:
        3 of them
}
