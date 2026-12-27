/*
 * Aegisstatic Built-in Rule Pack: Infostealers & Credential Harvesting
 */

rule Aegisstatic_Stealer_Browser_Credential_Harvest
{
    meta:
        description = "Targets Chromium/Firefox credential stores alongside Windows DPAPI decryption"
        category = "stealer"
        family = "Generic.InfoStealer"
        severity = "HIGH"
    strings:
        $c1 = "\\Google\\Chrome\\User Data\\Default\\Login Data" ascii wide nocase
        $c2 = "\\Microsoft\\Edge\\User Data\\Default\\Login Data" ascii wide nocase
        $c3 = "\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Login Data" ascii wide nocase
        $c4 = "Local State" ascii wide
        $dpapi = "CryptUnprotectData" ascii
        $sql = "SELECT origin_url, username_value, password_value" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (($dpapi and any of ($c1, $c2, $c3)) or ($sql and $c4))
}

rule Aegisstatic_Stealer_Webhook_Exfiltration
{
    meta:
        description = "Contains hardcoded Discord webhook or Telegram Bot API exfiltration endpoint"
        category = "stealer"
        family = "Generic.WebhookStealer"
        severity = "HIGH"
    strings:
        $d1 = "discord.com/api/webhooks/" ascii wide nocase
        $d2 = "discordapp.com/api/webhooks/" ascii wide nocase
        $t1 = "api.telegram.org/bot" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Aegisstatic_Stealer_CryptoWallet_Paths
{
    meta:
        description = "Targets multiple desktop cryptocurrency wallet directories"
        category = "stealer"
        family = "Generic.CryptoStealer"
        severity = "HIGH"
    strings:
        $w1 = "\\Exodus\\exodus.wallet" ascii wide nocase
        $w2 = "\\Electrum\\wallets" ascii wide nocase
        $w3 = "\\Atomic\\Local Storage" ascii wide nocase
        $w4 = "\\MetaMask" ascii wide nocase
        $w5 = "wallet.dat" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
