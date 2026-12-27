/*
 * Aegisstatic Built-in Rule Pack: Ransomware & Impact Behaviors
 */

rule Aegisstatic_Ransomware_ShadowCopy_Wipe
{
    meta:
        description = "Detects explicit Volume Shadow Copy deletion commands"
        category = "ransomware"
        family = "Generic.Ransomware.ShadowWipe"
        severity = "HIGH"
    strings:
        $vss1 = "vssadmin delete shadows" ascii wide nocase
        $vss2 = "vssadmin.exe delete shadows" ascii wide nocase
        $wmic = "wmic shadowcopy delete" ascii wide nocase
        $wb = "wbadmin delete catalog" ascii wide nocase
        $bcd = "recoveryenabled no" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (any of ($vss*, $wmic, $wb) or ($bcd and any of ($vss*, $wmic)))
}

rule Aegisstatic_Ransomware_RansomNote_Artifacts
{
    meta:
        description = "Detects common ransomware extortion note phrasing combined with encryption indicators"
        category = "ransomware"
        family = "Generic.Ransomware"
        severity = "HIGH"
    strings:
        $r1 = "All your files have been encrypted" ascii wide nocase
        $r2 = "Your files are encrypted" ascii wide nocase
        $r3 = "README_TO_DECRYPT" ascii wide nocase
        $r4 = "HOW_TO_RESTORE_FILES" ascii wide nocase
        $btc = "bitcoin" ascii wide nocase
        $tor = ".onion" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of ($r*) and ($btc or $tor)
}
