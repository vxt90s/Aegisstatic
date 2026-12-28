<p align="center">
  <img src="assets/aegis.png" alt="Aegisstatic Logo" width="110" />
</p>

<h1 align="center">Aegisstatic</h1>

<p align="center">
  <strong>Calibrated Static Windows PE &amp; YARA-X Malware Analyzer (<code>.exe</code>, <code>.dll</code>, <code>.sys</code>).</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.0.0-f59e0b?style=flat-square" alt="Version 1.0.0" />
  <img src="https://img.shields.io/badge/platform-Windows%20x64-d97706?style=flat-square" alt="Windows x64" />
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square" alt="Python 3.9+" />
  <img src="https://img.shields.io/badge/engine-YARA--X%20%2B%20PE%20Heuristics-ea580c?style=flat-square" alt="YARA-X Engine" />
</p>

---

## What Is Aegisstatic?

**Aegisstatic v1.0.0** safely inspects Windows executables **without running them** (*static analysis*) and produces a calibrated **0–100 risk score** with plain-English reasons for every finding.

Unlike naive scanners that false-positive on official Microsoft apps, drivers, or game launchers, Aegisstatic pairs **VirusTotal's Rust YARA-X signature engine** with **Authenticode/EV certificate verification, permissive PE parsing, and MITRE ATT&CK behavioral chains** to keep legitimate software clean while catching packed loaders, injectors, infostealers, and ransomware.

---

## Key Features

| Layer | What Aegisstatic Checks |
| :--- | :--- |
| **Authenticode, Catalog & EV Trust** | Verifies both embedded Authenticode and Windows `.cat` catalog signatures against the OS trust store, recognizes hardware-vetted **Extended Validation (EV)** certificates, and immediately flags `HashMismatch` tampering or unverified trailing payloads appended after the certificate table. |
| **YARA-X Rust Engine + Rule Packs** | Runs VirusTotal's modern Rust **`yara-x`** engine (with automatic fallback to legacy `yara-python`) across all `.yar`/`.yara` packs in `yara_rules/` (`packers.yar`, `stealers.yar`, `ransomware.yar`, `evasion.yar`, plus anything you drop into `yara_rules/community/`). Fault-isolated compilation skips broken community rules without crashing, and rules are cached in memory. |
| **Permissive PE & Entropy Engine** | Dual backend (`pefile` + built-in zero-dependency permissive PE32/PE32+ parser) recovers malformed headers instead of crashing. Uses OS memory-mapped I/O (`mmap`), chunked 1 MB streaming hashes, and section-aware sliding-window entropy so 600+ MB installers scan in seconds while ignoring compressed `.rsrc`/CAB overlays. |
| **MITRE ATT&CK Behavior Chains** | Never penalizes standalone CRT/Win32 APIs (`VirtualAlloc`, `IsDebuggerPresent`, `LoadLibraryW`). Scores only correlated attack chains: Remote Process Injection (`T1055.001`), Process Hollowing (`T1055.012`), Minimal-Import Packed Loaders (`T1027.002`), AMSI/ETW Bypass (`T1562.001`), LSASS Dumping (`T1003.001`), Ransomware (`T1486`), Global Hook Keylogging (`T1056.001`), and Run-Key Persistence (`T1547.001`). |
| **Smart ASCII & UTF-16LE IOC Filter** | Extracts ASCII and Windows Unicode strings while excluding the PKCS#7 certificate table (preventing ASN.1 DER CA URL bleed). Flags destructive commands (`vssadmin delete shadows`, Defender tampering, hidden PowerShell), Discord/Telegram webhooks, `.onion` addresses, and raw public-IP C2 URLs while filtering benign OS/CA domains. |
| **Desktop GUI, CLI & Reports** | Dark-mode Tkinter desktop app with Aegis branding with live stage progress bar and elapsed timer, folder-capable CLI, standalone HTML reports, JSON export, and optional hash-only MalwareBazaar / VirusTotal lookups (**your file is never uploaded**). |

---

## Understanding the Score

| Score | Verdict | Meaning |
| :---: | :--- | :--- |
| **0 – 19** | **TRUSTED / CLEAN** or **CLEAN / LOW RISK** | Normal profile. Validly signed UPX binaries display `TRUSTED / CLEAN (UPX PACKED)` so you still know they are packed. |
| **20 – 44** | **SUSPICIOUS (REVIEW RECOMMENDED)** | Unusual traits worth reviewing in the Sections, YARA-X, ATT&CK, and IOC tabs before trusting. |
| **45 – 69** | **HIGH RISK** | Strong warning signs such as tampered signatures, active malware chains, or stolen-certificate threats. |
| **70 – 100** | **LIKELY MALICIOUS** | Multiple high-confidence malware behaviors, packing anomalies, YARA family matches, or confirmed threat-intel hits. |

---

## Download & Run (Standalone `.exe` — No Python Needed)

Download the pre-built Windows x64 binaries from the **Releases** page (or the latest **Actions → Build Windows Release** artifact):

* **`Aegisstatic.exe`** — Standalone desktop GUI (double-click to run)
* **`aegisstatic-cli.exe`** — Standalone command-line scanner
* **`Aegisstatic-Portable-win64.zip`** — Both executables + editable `yara_rules/` folder
* **`SHA256SUMS.txt`** — Checksums to verify your download

### Verify Download Checksum on Windows
```powershell
Get-FileHash -Algorithm SHA256 .\Aegisstatic.exe
```
Compare the printed hash with the matching entry in `SHA256SUMS.txt`.

---

## Run from Source (Python 3.9+)

Install VirusTotal's Rust **YARA-X** engine and `pefile`:

```powershell
pip install -r requirements.txt
```

### Launch Desktop GUI
Double-click **`run_aegis.bat`** on Windows, or run:
```powershell
python aegis_gui.py
```

### Command Line (CLI)
```powershell
# Scan a single file (auto-loads all packs in yara_rules/)
python aegis_cli.py "sample.exe"

# Export standalone HTML + JSON reports
python aegis_cli.py "sample.exe" --html report.html --json report.json

# Point to a custom folder of community YARA packs
python aegis_cli.py "sample.exe" --yara "C:\Path\To\community_rules\"

# Scan an entire folder with optional hash-only MalwareBazaar lookup
python aegis_cli.py "C:\Samples\" --malwarebazaar
```

---

## Building the `.exe` via GitHub Actions (or Locally)

### Automated GitHub Actions Build & Release
This repository includes `.github/workflows/build-windows.yml`, which automatically runs all 19 tests and builds `Aegisstatic.exe`, `aegisstatic-cli.exe`, `Aegisstatic-Portable-win64.zip`, and `SHA256SUMS.txt` on `windows-latest`:

* **Every push to `main`:** Download the built `.exe` files from **Actions → Build Windows Release → Artifacts (`Aegisstatic-Windows-x64`)**.
* **Publishing a public Release (e.g., `v1.0.0`):** Push a version tag and GitHub Actions automatically creates the Release and attaches all `.exe` files and `SHA256SUMS.txt`:
  ```powershell
  git tag v1.0.0
  git push origin v1.0.0
  ```

### Local Windows Build
```powershell
powershell -ExecutionPolicy Bypass -File .\build-windows.ps1
```

---

## Adding Community YARA Rule Packs

Drop any `.yar` or `.yara` files (from YARA-Rules, Neo23x0 Signature-Base, Elastic Protections, or ReversingLabs) into **`yara_rules/community/`** (or into a `yara_rules/` folder right next to `Aegisstatic.exe`). Aegisstatic discovers, validates, caches, and scans them automatically without rebuilding.

---

## Run Automated Tests

```powershell
python -m unittest discover -s tests -v
```

---

## Project Structure

```text
Aegisstatic/
├── .github/workflows/
│   └── build-windows.yml    # Automated Windows x64 CI + GitHub Release .exe builder
├── aegis_gui.py             # Dark-mode Tkinter desktop app
├── aegis_cli.py             # Command-line scanner (file or folder)
├── build_exe.py             # PyInstaller builder (Aegisstatic.exe + CLI + portable zip)
├── build-windows.ps1        # Local Windows x64 build script
├── run_aegis.bat            # Double-click source launcher for Windows
├── requirements.txt         # Recommended packages (yara-x, pefile)
├── assets/
│   ├── aegis.ico            # Multi-resolution Windows app icon
│   ├── aegis.png            # High-res logo
│   └── aegis_36.png         # Header badge logo
├── yara_rules/
│   ├── packers.yar          # UPX, VMProtect, Themida, MPRESS/ASPack
│   ├── ransomware.yar       # Shadow copy wipes & ransom notes
│   ├── stealers.yar         # Browser credentials, wallets, webhooks
│   ├── evasion.yar          # Defender tampering & AMSI/ETW bypass
│   └── community/           # Drop third-party .yar/.yara packs here
├── aegisstatic/             # Core static analysis engine
└── tests/
    └── test_analyzer.py     # 19 automated PE, EV cert, YARA-X & performance tests
```

---

## Safety Note

Aegisstatic **never executes** target files—it only reads raw bytes. Still, always handle live malware samples inside an isolated VM (Windows Sandbox, VirtualBox, or Flare-VM).
