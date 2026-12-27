from __future__ import annotations

from typing import Dict, Iterable, List, Set

from .models import CapabilityFinding, PEInfo


def _collect_all_imports(pe: PEInfo) -> Set[str]:
    names: Set[str] = set()
    for funcs in pe.imports.values():
        names.update(funcs)
    for funcs in pe.delay_imports.values():
        names.update(funcs)
    return names


def _matched(imports: Set[str], candidates: Iterable[str]) -> List[str]:
    found = [c for c in candidates if c in imports]
    return sorted(set(found))


def detect_capabilities(pe: PEInfo, ascii_and_wide_strings: Set[str]) -> List[CapabilityFinding]:
    """Detect multi-API behavioral chains mapped to MITRE ATT&CK.

    Crucial anti-false-positive design:
    Standalone CRT/Win32 APIs (VirtualAlloc, LoadLibraryW, GetProcAddress,
    IsDebuggerPresent, CreateProcessW, RegOpenKeyExW) NEVER trigger risk
    points on their own. Only correlated multi-API chains do.
    """
    imports = _collect_all_imports(pe)
    strings_lower = {s.lower() for s in ascii_and_wide_strings}
    findings: List[CapabilityFinding] = []

    def has_str_any(needles: Iterable[str]) -> List[str]:
        hits = []
        for n in needles:
            nl = n.lower()
            if any(nl in s for s in strings_lower):
                hits.append(n)
        return hits

    # 1. Remote Process Injection Chain (T1055.001 / T1055.003)
    open_proc = _matched(imports, ["OpenProcess", "NtOpenProcess", "ZwOpenProcess"])
    alloc_rem = _matched(imports, ["VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory"])
    write_rem = _matched(imports, ["WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory"])
    exec_rem = _matched(
        imports,
        [
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtCreateThreadEx",
            "RtlCreateUserThread",
            "QueueUserAPC",
            "NtQueueApcThread",
            "SetThreadContext",
        ],
    )
    if open_proc and alloc_rem and write_rem and exec_rem:
        findings.append(
            CapabilityFinding(
                id="CAP_REMOTE_INJECTION",
                name="Remote Process Injection Chain",
                severity="HIGH",
                mitre_id="T1055.001",
                mitre_tactic="Defense Evasion / Privilege Escalation",
                matched_apis=open_proc + alloc_rem + write_rem + exec_rem,
                description="Full API chain to open a foreign process, allocate/write memory, and hijack/create a remote thread.",
            )
        )

    # 2. Process Hollowing Chain (T1055.012)
    create_proc = _matched(imports, ["CreateProcessA", "CreateProcessW", "CreateProcessInternalW"])
    unmap = _matched(imports, ["NtUnmapViewOfSection", "ZwUnmapViewOfSection"])
    resume = _matched(imports, ["ResumeThread", "NtResumeThread"])
    if create_proc and unmap and write_rem and resume:
        findings.append(
            CapabilityFinding(
                id="CAP_PROCESS_HOLLOWING",
                name="Process Hollowing Chain",
                severity="HIGH",
                mitre_id="T1055.012",
                mitre_tactic="Defense Evasion",
                matched_apis=create_proc + unmap + write_rem + resume,
                description="Spawns a suspended process, unmaps its image, writes replacement code, and resumes execution.",
            )
        )

    # 3. Minimal Import Table + Dynamic API Resolution (Packed / Staged Loader) (T1027.002)
    load_lib = _matched(imports, ["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "LdrLoadDll"])
    get_proc = _matched(imports, ["GetProcAddress", "LdrGetProcedureAddress"])
    vprotect = _matched(imports, ["VirtualProtect", "VirtualAlloc", "NtProtectVirtualMemory"])
    if (
        not pe.is_dotnet
        and not pe.is_driver
        and 0 < pe.total_import_count <= 15
        and load_lib
        and get_proc
    ):
        sev = "HIGH" if (vprotect or any(s.is_executable and s.entropy >= 7.0 for s in pe.sections)) else "MEDIUM"
        findings.append(
            CapabilityFinding(
                id="CAP_MINIMAL_DYNAMIC_LOADER",
                name="Minimal Imports with Dynamic API Resolution",
                severity=sev,
                mitre_id="T1027.002",
                mitre_tactic="Defense Evasion",
                matched_apis=load_lib + get_proc + vprotect,
                description=(
                    f"Only {pe.total_import_count} static imports combined with LoadLibrary/GetProcAddress — "
                    "typical of packed binaries or shellcode loaders hiding their real APIs."
                ),
            )
        )

    # 4. AMSI / ETW Patching / Evasion (T1562.001)
    amsi_etw_hits = has_str_any(["AmsiScanBuffer", "AmsiOpenSession", "EtwEventWrite", "NtTraceEvent"])
    if amsi_etw_hits and vprotect and get_proc:
        findings.append(
            CapabilityFinding(
                id="CAP_AMSI_ETW_PATCH",
                name="AMSI / ETW Memory Patching Pattern",
                severity="HIGH",
                mitre_id="T1562.001",
                mitre_tactic="Defense Evasion",
                matched_apis=amsi_etw_hits + vprotect + get_proc,
                description="References AMSI/ETW telemetry functions alongside dynamic resolution and memory protection changes.",
            )
        )

    # 5. Credential / LSASS Dumping (T1003.001)
    minidump = _matched(imports, ["MiniDumpWriteDump"])
    cred_str = has_str_any(["lsass.exe", "sekurlsa", "SeDebugPrivilege"])
    if (minidump and (open_proc or cred_str)) or (
        "lsass.exe" in cred_str and "SeDebugPrivilege" in cred_str and open_proc
    ):
        findings.append(
            CapabilityFinding(
                id="CAP_LSASS_DUMP",
                name="LSASS / Credential Memory Dumping Pattern",
                severity="HIGH",
                mitre_id="T1003.001",
                mitre_tactic="Credential Access",
                matched_apis=minidump + open_proc + cred_str,
                description="Combines process memory dumping or debug privilege escalation with LSASS targeting.",
            )
        )

    # 6. Ransomware Mass-Encryption Pattern (T1486)
    file_enum = _matched(imports, ["FindFirstFileA", "FindFirstFileW", "FindFirstFileExW"])
    file_next = _matched(imports, ["FindNextFileA", "FindNextFileW"])
    crypto_enc = _matched(
        imports,
        ["CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "CryptImportKey", "CryptDeriveKey"],
    )
    ransom_cmd = has_str_any(["vssadmin", "wbadmin", "shadowcopy", "recoveryenabled"])
    if file_enum and file_next and crypto_enc and (ransom_cmd or _matched(imports, ["MoveFileExW", "DeleteFileW", "DeleteFileA"])):
        sev = "HIGH" if ransom_cmd else "MEDIUM"
        findings.append(
            CapabilityFinding(
                id="CAP_RANSOMWARE_PATTERN",
                name="Recursive File Enumeration + Encryption Pattern",
                severity=sev,
                mitre_id="T1486",
                mitre_tactic="Impact",
                matched_apis=file_enum + file_next + crypto_enc + ransom_cmd,
                description="Enumerates directories while importing cryptographic encryption APIs"
                + (" and referencing Volume Shadow Copy tampering." if ransom_cmd else "."),
            )
        )

    # 7. Keylogging / Input Capture (T1056.001)
    # Require an actual global hook (SetWindowsHookEx) alongside key/window APIs
    # for MEDIUM risk; plain GetAsyncKeyState/GetKeyState polling (used routinely
    # by game launchers, overlays, and hotkeys) is logged transparently as INFO.
    hook_api = _matched(imports, ["SetWindowsHookExA", "SetWindowsHookExW"])
    key_api = _matched(imports, ["GetAsyncKeyState", "GetKeyState", "GetKeyboardState"])
    fg_api = _matched(imports, ["GetForegroundWindow"])
    if hook_api and (key_api or fg_api):
        findings.append(
            CapabilityFinding(
                id="CAP_KEYLOGGER",
                name="Keyboard Hooking / Keystroke Capture",
                severity="MEDIUM",
                mitre_id="T1056.001",
                mitre_tactic="Collection",
                matched_apis=hook_api + key_api + fg_api,
                description="Installs a Windows keyboard/input hook alongside key-state or active-window tracking.",
            )
        )
    elif len(key_api) >= 2 and fg_api:
        findings.append(
            CapabilityFinding(
                id="CAP_INFO_INPUT_POLLING",
                name="Keyboard State Polling (Informational)",
                severity="INFO",
                mitre_id="T1056.001",
                mitre_tactic="Collection / Game Overlay or Hotkeys",
                matched_apis=key_api + fg_api,
                description="Polls key state without global hooks (common in game overlays, launchers, and media hotkeys).",
            )
        )

    # 8. Registry Run-Key Persistence (T1547.001)
    reg_set = _matched(imports, ["RegSetValueExA", "RegSetValueExW", "RegSetKeyValueW"])
    run_key_str = has_str_any(["CurrentVersion\\Run", "CurrentVersion\\RunOnce"])
    if reg_set and run_key_str:
        findings.append(
            CapabilityFinding(
                id="CAP_REGISTRY_RUN_PERSISTENCE",
                name="Registry Run-Key Persistence",
                severity="MEDIUM",
                mitre_id="T1547.001",
                mitre_tactic="Persistence",
                matched_apis=reg_set + run_key_str,
                description="Writes values and references Windows Auto-Start Registry Run keys.",
            )
        )

    # 9. Informational Capabilities (0 risk points — shown transparently to analyst)
    net_apis = _matched(
        imports,
        [
            "InternetOpenA", "InternetOpenW", "InternetConnectW", "HttpSendRequestW",
            "WinHttpOpen", "WinHttpSendRequest", "URLDownloadToFileA", "URLDownloadToFileW",
            "WSAStartup", "connect", "send", "recv",
        ],
    )
    if net_apis:
        findings.append(
            CapabilityFinding(
                id="CAP_INFO_NETWORK",
                name="Network Communication (Informational)",
                severity="INFO",
                mitre_id="T1071",
                mitre_tactic="Command and Control / Normal Networking",
                matched_apis=net_apis[:8],
                description="Standard Windows networking APIs (common in both legitimate apps and malware).",
            )
        )

    svc_apis = _matched(imports, ["OpenSCManagerA", "OpenSCManagerW", "CreateServiceA", "CreateServiceW"])
    if svc_apis:
        findings.append(
            CapabilityFinding(
                id="CAP_INFO_SERVICE",
                name="Windows Service Management (Informational)",
                severity="INFO",
                mitre_id="T1543.003",
                mitre_tactic="Persistence / System Installer",
                matched_apis=svc_apis,
                description="Interacts with Windows Service Control Manager (normal for installers/services).",
            )
        )

    return findings
