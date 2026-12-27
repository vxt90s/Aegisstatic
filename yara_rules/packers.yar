/*
 * Aegisstatic Built-in Rule Pack: Packers & Protectors
 * Note: category = "packer" ensures validly signed UPX installers (like GOG Galaxy)
 * are still identified as packed without triggering false-positive malware alarms.
 */

rule Aegisstatic_Packer_UPX
{
    meta:
        description = "Detects UPX executable packer markers"
        category = "packer"
        family = "UPX"
        severity = "MEDIUM"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_sig = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and $upx_sig and ($upx0 or $upx1)
}

rule Aegisstatic_Packer_VMProtect
{
    meta:
        description = "Detects VMProtect commercial protector section markers"
        category = "packer"
        family = "VMProtect"
        severity = "MEDIUM"
    strings:
        $vmp0 = ".vmp0" ascii
        $vmp1 = ".vmp1" ascii
        $vmp2 = ".vmp2" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Aegisstatic_Packer_Themida_WinLicense
{
    meta:
        description = "Detects Themida / WinLicense obfuscator markers"
        category = "packer"
        family = "Themida"
        severity = "MEDIUM"
    strings:
        $t1 = ".themida" ascii nocase
        $t2 = ".winlice" ascii nocase
        $t3 = "Oreans Technologies" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Aegisstatic_Packer_MPRESS_ASPack
{
    meta:
        description = "Detects MPRESS or ASPack executable packers"
        category = "packer"
        family = "MPRESS/ASPack"
        severity = "MEDIUM"
    strings:
        $m1 = ".MPRESS1" ascii
        $m2 = ".MPRESS2" ascii
        $a1 = ".aspack" ascii nocase
        $a2 = ".adata" ascii nocase
    condition:
        uint16(0) == 0x5A4D and (($m1 and $m2) or ($a1 and $a2))
}
