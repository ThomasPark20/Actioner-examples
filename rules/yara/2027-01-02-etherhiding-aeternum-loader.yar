rule EtherHiding_Aeternum_Loader
{
    meta:
        description = "Detects Aeternum botnet loader (Build.exe) used in EtherHiding blockchain C2 campaigns"
        author = "CTI Analyst (DRAFT)"
        date = "2027-01-02"
        reference = "https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/"
        hash = "5bfb25b8255b61e5ffdf6804451534bcfa9f1dfd225e6c8cdcefb5f50d846898"
        severity = "high"

    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $mz = { 4D 5A }

        $func_getDomain = "getDomain" ascii wide
        $func_updateDomain = "updateDomain" ascii wide
        $admin_check = "You are not the admin" ascii wide

        $selector1 = { b6 8d 18 09 }
        $selector2 = { b2 49 cd 2d }

        $contract1 = "0x04E25a563f159308FC3E15fE9Ccc9D2CF623D0cc" ascii wide
        $contract2 = "0x16dA95799CB8aB203f83e01AFC030B1217198Da4" ascii wide
        $contract3 = "0x27c7c36981c1ed5cFA2DCDb4B43C27A6BaF6bEa8" ascii wide

        $c2_1 = "enter-pverif-code.info" ascii wide
        $c2_2 = "cdnjsdelivr.beer" ascii wide

        $telegram = "api.telegram.org" ascii wide
        $loopback = "127.0.0.1:7101" ascii wide

        $github1 = "github.com/lencod/" ascii wide
        $github2 = "github.com/Mash3Do/" ascii wide

    condition:
        $mz at 0 and
        (
            ( $upx0 and $upx1 and 2 of ($func_*, $admin_check, $selector*, $contract*) ) or
            ( 3 of ($func_*, $admin_check, $selector*, $contract*, $c2_*, $telegram, $loopback, $github*) )
        )
}
