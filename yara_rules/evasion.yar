/*
 * Aegisstatic Built-in Rule Pack: Defense Evasion & Injection
 */

rule Aegisstatic_Evasion_Defender_Tampering
{
    meta:
        description = "Detects PowerShell commands that disable Windows Defender protection"
        category = "evasion"
        family = "Generic.DefenderTamper"
        severity = "HIGH"
    strings:
        $d1 = "DisableRealtimeMonitoring" ascii wide nocase
        $d2 = "DisableBehaviorMonitoring" ascii wide nocase
        $s1 = "Set-MpPreference" ascii wide nocase
        $s2 = "Add-MpPreference" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of ($d*) and any of ($s*)
}

rule Aegisstatic_Evasion_AMSI_ETW_Patch
{
    meta:
        description = "References AMSI/ETW telemetry APIs alongside dynamic resolution and VirtualProtect"
        category = "evasion"
        family = "Generic.AMSI_ETW_Bypass"
        severity = "HIGH"
    strings:
        $a1 = "AmsiScanBuffer" ascii wide
        $a2 = "EtwEventWrite" ascii wide
        $vp = "VirtualProtect" ascii
        $gp = "GetProcAddress" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($a*) and $vp and $gp
}
