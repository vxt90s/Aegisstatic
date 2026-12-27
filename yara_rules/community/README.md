# Community YARA Rule Packs

Drop any `.yar` or `.yara` rule files (or subdirectories of rules) into this folder.
Aegisstatic automatically discovers, compiles, and caches every rule file in `yara_rules/` recursively on startup.

## Fault Isolation
If a third-party community rule has a syntax error or requires an unavailable module, Aegisstatic skips **only that broken file**, logs a warning in the report, and keeps scanning with all other valid rule packs.

## Recommended Open-Source Rule Collections
- **YARA-Rules Project:** https://github.com/Yara-Rules/rules (packers, crypto, malware families)
- **Neo23x0 Signature-Base:** https://github.com/Neo23x0/signature-base (APT, ransomware, webshells, stealers)
- **Elastic Protections Artifacts:** https://github.com/elastic/protections-artifacts (Windows malware families)
- **ReversingLabs YARA Rules:** https://github.com/reversinglabs/reversinglabs-yara-rules (infostealers, loaders, ransomware)

## Optional Rule Metadata Recognized by Aegisstatic
```yara
rule Example_Family_Rule {
    meta:
        description = "Short explanation shown in reports"
        family = "LummaStealer"      // Displayed in Detected Families
        category = "stealer"         // packer | stealer | ransomware | evasion | malware
        severity = "HIGH"            // HIGH | MEDIUM | INFO
    ...
}
```
