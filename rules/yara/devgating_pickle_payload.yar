rule DevGating_Pickle_Payload : supply_chain pypi
{
    meta:
        description = "Detects DevGating PyPI malware pickle payload hidden as default.config file. The payload uses pickle deserialization to call builtins.eval on a base64-encoded stage that checks sys.modules for the requests library dependency."
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer"
        hash1 = "824b3df224c9052ae9c01f4dc6807014eecb37855fc888b16c9098887f962fb0"
        hash2 = "8b39970f7fc5c58646980092f0114753280ca5ed7df00f3e8d0774f430281631"

    strings:
        $pickle_header = { 80 05 }
        $builtin_eval = "builtins\neval" ascii
        $b64decode = "b64decode" ascii
        $config_name = "default.config" ascii
        $sys_modules = "sys.modules" ascii
        $md5_key = "6a3221b95503aa1ac28f3469f9073016" ascii
        $requests_trigger = "requests.packages.urllib3.util.connection" ascii
        $requests_trigger2 = "requests.packages.urllib3.util.request" ascii
        $xor_decrypt = "xor" ascii
        $pickle_loads = "pickle.loads" ascii
        $load_config = "load_config" ascii
        $zlib_decompress = "zlib" ascii

    condition:
        (
            ($pickle_header at 0 and ($builtin_eval or $b64decode))
            or ($config_name and $pickle_loads and ($sys_modules or $md5_key))
            or ($md5_key and ($requests_trigger or $requests_trigger2))
            or ($load_config and $pickle_loads and $zlib_decompress and ($b64decode or $xor_decrypt))
        )
}

rule DevGating_PTH_Persistence : supply_chain pypi persistence
{
    meta:
        description = "Detects DevGating PyPI malware .pth persistence files and py_log2 loader package used to maintain execution across Python interpreter restarts"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer"
        hash1 = "d3927b5df082941274e3774df444ed34e6326045ba18af9ec20127cb8d4932bf"

    strings:
        $pth_import = "import py_log2" ascii
        $py_log2_init = "py_log2" ascii
        $cached_module = "__cached__" ascii
        $pth_name = "py_abi2-log.pth" ascii
        $lock_path_linux = "/tmp/pylog.txt" ascii
        $lock_path_win = "pylog.txt" ascii
        $memfd_create = "memfd_create" ascii
        $proc_self_fd = "/proc/self/fd/" ascii
        $flock = "fcntl.flock" ascii
        $npoint = "npoint.io" ascii
        $pip3_update = "pip3-update.py" ascii

    condition:
        (
            ($pth_import)
            or ($pth_name and ($lock_path_linux or $lock_path_win))
            or ($py_log2_init and $cached_module and ($memfd_create or $proc_self_fd))
            or ($npoint and ($memfd_create or $pip3_update) and $flock)
        )
}

rule DevGating_NativeModule : supply_chain pypi native
{
    meta:
        description = "Detects DevGating basic-crypt native shared object used for environment-gated payload delivery in the colook/basic-crypt package pair"
        author = "Actioner"
        date = "2026-12-07"
        reference = "https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer"
        hash_linux = "c7b794f17288e30aeb665530f7f358887a2861889c53f24fa29b7b8e8a69258b"

    strings:
        $native_so = "_native.so" ascii
        $native_pyd = "_native.pyd" ascii
        $distutils_hack = "_distutils_hack" ascii
        $base_py = "__base__.py" ascii
        $build_path = "C:\\Users\\Samsung\\Desktop\\UIPackage" ascii
        $supabase = "supabase.co" ascii
        $register_func = "/functions/v1/register" ascii

    condition:
        (
            ($build_path)
            or ($distutils_hack and $base_py and ($supabase or $register_func))
            or ($native_so and $supabase)
            or ($native_pyd and $supabase)
        )
}
