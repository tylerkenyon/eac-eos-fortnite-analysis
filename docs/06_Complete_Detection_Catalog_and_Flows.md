# 06. Complete EAC-EOS Detection Catalog, Mechanisms & Execution Flows

> **Scope:** Exhaustive technical reference of **every check, detection surface, memory region reference, telemetry tag, and end-to-end execution/reporting flow** in Fortnite's **Easy Anti-Cheat (EOS)** stack across [EasyAntiCheat_EOS.exe](../samples/01_Service_and_Driver/EasyAntiCheat_EOS.exe), [easyanticheat_x64.eac](../samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac) ([unpacked](../scripts/output/unpacked_dll_strings.txt)), [EOSSDK-Win64-Shipping.dll](../samples/02_Game_Launchers_and_SDK/EOSSDK-Win64-Shipping.dll), [EasyAntiCheat_EOS.sys](../samples/01_Service_and_Driver/EasyAntiCheat_EOS.sys) (v3.2.0, `Core.pdb`), and the server-pushed `pbrules.bin` / `REMOTE_MODULE_LOAD` pipeline.
>
> - **Sections 1–10:** Detection mechanisms, telemetry tags, and enforcement flows.
> - **Section 11:** [Complete Memory Region Reference & Verification Matrix](#11-complete-memory-region-reference--verification-matrix) — exact VAs/RVAs, Windows structures, and step-by-step check procedures for every EAC, Usermode, Kernel, Physical, Firmware, and GPU memory region.

---

## Master Detection & Telemetry Pipeline

Every detection across Ring-3 and Ring-0 converges into a unified, compressed, ECDSA-signed telemetry pipeline before reaching Epic's backend (`api.epicgames.dev` / `eteventstream`).

```mermaid
flowchart TB
    subgraph Triggers["1. Detection Surfaces"]
        PF["Pre-Flight & Launcher Checks (a.dll / EasyAntiCheat_EOS.exe)"]
        R3["Usermode Agent Workers (scan / integrity / capture / input / env)"]
        R0["Kernel Callbacks & Probes (Ob / Ps / Cm / Flt / ETW-TI / Devi / UsbC)"]
        HOT["Server-Pushed Auxiliary Scanners (REMOTE_MODULE_LOAD)"]
    end

    subgraph IPC["2. Normalization & IPC"]
        RING["Kernel Ring Buffer + BE-in-LE Envelope (0x1000..0x1200)"]
        SHM["Global\\EasyAntiCheat_EOSBin + EOSEvent*"]
        PIPE["Named Pipe: \\\\.\\pipe\\EasyAntiCheat_EOS_<PID>"]
    end

    subgraph Pack["3. Framing, Compression & Signing"]
        TAG["Tag (0x0001..0x00A0) + Flag ID (0x10xx..0x1Dxx) + Severity (0..3)"]
        ZSTD["Zstd Frame (0x28B52FFD + 8 KB Dict) + AES-256-GCM / TLS 1.2"]
        ECDSA["ECDSA-P256 / ECS1 Attestation + Session Cookie XOR"]
    end

    subgraph Backend["4. Server Correlation & Enforcement"]
        TRUST["Server Trust-Score & Feature-Flag Dial (tick & 7 rotation)"]
        CORR["Cross-Session Correlation (Daily / Weekly)"]
        ACT["8-Tier Enforcement: Kick -> Soft -> Shadow -> Hard -> HWID Ban"]
    end

    PF -->|"Abort Launch / Error Code"| SHM
    R3 --> TAG
    R0 --> RING --> SHM --> PIPE --> TAG
    HOT --> TAG
    TAG --> ZSTD --> ECDSA --> TRUST --> CORR --> ACT
    TRUST -->|"Next-Session Feature Flags"| R0
    TRUST -->|"Hot-Push Scanner"| HOT
```

### Severity & Flag-ID Taxonomy

| Severity | Meaning | Immediate Client Action | Backend Action |
| :---: | :--- | :--- | :--- |
| **`0`** | Info / Baseline | Logged silently | Updates hardware/trust baseline |
| **`1`** | Soft Warning | Silent telemetry | Lowers session trust score; enables deeper flags next session |
| **`2`** | Hard Flag | Deferred or `Kick` | Queued for cross-session correlation / ban wave |
| **`3`** | Fatal Violation | Immediate `Game Security Violation` / terminate | Instant or near-realtime ban + HWID correlation |

| Flag Prefix | Detection Family | Flag Prefix | Detection Family |
| :---: | :--- | :---: | :--- |
| `0x10xx` | Module / VAD / Shellcode / Injection | `0x17xx` | Debugger |
| `0x11xx` | Thread anomalies | `0x18xx` | VM / Hypervisor |
| `0x12xx` | Handle / API access | `0x19xx` | Registry / BCD |
| `0x13xx` | Window / Overlay | `0x1Axx` | Input anomaly |
| `0x14xx` | Hook / Integrity | `0x1Bxx` | Frame-capture overlay |
| `0x15xx` | Driver / Signing | `0x1Cxx` | Environmental fingerprint drift |
| `0x16xx` | Process / Parent | `0x1Dxx` | Server-pushed (`REMOTE_MODULE_LOAD`) scanner |

---

## 1. Pre-Flight & Launcher Wrapper Checks (`easyanticheat_x64.unpacked.dll` / `EasyAntiCheat_EOS.exe`)

Executed **before** `FortniteClient-Win64-Shipping.exe` enters gameplay. Any fatal failure aborts launch with a localized `launcher_error.*`, `setup_error.*`, or `game_error.*` code (extracted directly from `easyanticheat_x64.unpacked.dll` `.rdata`).

```mermaid
flowchart TD
    L1["FortniteClient-Win64-Shipping_EAC_EOS.exe"] --> L2["Decrypt easyanticheat_x64.eac -> a.dll"]
    L2 --> L3["OS / Arch / FS Checks (22H2, x64, Non-UNC, Non-CaseSensitive, Non-EFS, No .local)"]
    L3 -->|"Fail"| E1["Abort: launcher_error.* / setup_error.*"]
    L3 -->|"Pass"| L4["Kernel Security State (DSE, KPP/PatchGuard, KD, DTrace, Verifier, Measured Boot)"]
    L4 -->|"Fail"| E2["Abort: error_kernel_dse / error_kernel_modified / error_patched_boot_loader"]
    L4 -->|"Pass"| L5["Pre-Flight Driver, Cert & Tool Blacklist Scan"]
    L5 -->|"Match"| E3["Abort: error_forbidden_tool / error_deleted_driver / error_forbidden_driver"]
    L5 -->|"Clean"| L6["StartService(EasyAntiCheat_EOS) + Spawn Protected Game"]
```

### 1.1 OS, Filesystem & Privilege Checks

| Check | Error String (`.rdata`) | Mechanism & Trigger |
| :--- | :--- | :--- |
| **OS Version Floor** | `launcher_error.error_win10_22h2_required` | Queries `RtlGetVersion` / `KUSER_SHARED_DATA`; rejects Windows builds older than Windows 10 22H2 (required for modern HVCI/KDP/ETW-TI guarantees). |
| **CPU Architecture** | `launcher_error.error_unsupported_arm64`, `error_bitset_64` | Rejects ARM64 hosts and 32-bit WOW64 launches (`x86-32` vs `x86-64`). |
| **Safe Mode** | `launcher_error.error_safe_mode` | Checks `InitSafeBootMode` / `SM_CLEANBOOT`; refuses to run in Safe Mode where kernel protections are inactive. |
| **UNC Network Path** | `launcher_error.error_uncpath_forbidden` | Blocks launching from `\\server\share` network paths (`PathIsUNCW`). |
| **Case-Sensitive Dir** | `launcher_error.error_case_sensitive_game_path` | Queries `FileCaseSensitiveInformation` (`NtQueryInformationFile`); blocks NTFS per-directory case sensitivity to prevent path-normalization bypasses. |
| **DotLocal Redirection** | `launcher_error.error_dotlocal` | Checks for `<exe>.local` file/directory DLL redirection hijacks. |
| **EFS Encryption** | `setup_error.error_encrypted` | Checks `FILE_ATTRIBUTE_ENCRYPTED` on the EasyAntiCheat installation folder. |
| **Disk / Memory / Privs** | `error_disk_space`, `error_memory`, `setup_error.error_rights` | Verifies free disk space, commit limit, admin elevation for service install, and `error_instance_count_limit` / `error_already_running`. |

### 1.2 Kernel Security-State & Secure-Core Pre-Flight

| Check | Error String (`.rdata`) | Mechanism & Trigger |
| :--- | :--- | :--- |
| **Driver Signature Enforcement** | `launcher_error.error_kernel_dse` | Queries `NtQuerySystemInformation(SystemCodeIntegrityInformation)` (`0x67`); flags `CODEINTEGRITY_OPTION_TESTSIGN` (`0x02`) or disabled DSE (`g_CiOptions` patched). |
| **Kernel Debugging** | `launcher_error.error_kernel_debug` | Queries `SystemKernelDebuggerInformation` (`0x23`); blocks `KdDebuggerEnabled` or `KdDebuggerNotPresent == FALSE`. |
| **Dynamic Tracing (DTrace)** | `launcher_error.error_dtrace_enabled` | Checks if Windows kernel DTrace (`nt!KdPitchDebugger` / DTrace ETW session) is enabled. |
| **Driver Verifier** | `launcher_error.error_driver_verifier_enabled` | Queries `SystemVerifierInformation` / registry `VerifyDriverLevel`; blocks active Driver Verifier (used to crash or intercept drivers). |
| **Patched Boot Loader** | `launcher_error.error_patched_boot_loader` | Validates Measured Boot (`WBCL`), `bootmgr.efi`/`winload.efi` integrity, and KPP status (`"Patched Windows boot loader detected. (Kernel Patch Protection disabled)"`). |
| **Kernel Modification** | `launcher_error.error_kernel_modified` | Detects forbidden modifications to `ntoskrnl.exe`, `securekernel.exe`, `hvix64.exe`, or `hvax64.exe`. |
| **Secure-Core Features** | `game_error.error_missing_secure_core_feature` | Checks `HVCI`, `Secure Boot`, and `IOMMU` / DMA Protection availability when required by tournament/flagged policy. |
| **Virtualization Pre-Flight** | `game_error.error_virtual` | Rejects blacklisted VMs (`"VirtualBox Exploit"`, `"VirtualHardwares"`). |

### 1.3 Driver, Certificate & Literal Tool Blacklist

- **Driver & Certificate Pre-Flight:**
  - `launcher_error.error_unsigned_driver` — Loaded kernel module lacks valid Authenticode/WHQL signature.
  - `launcher_error.error_deleted_driver` — Driver is present in `PsLoadedModuleList` / kernel space, but its backing `.sys` file on disk is missing (classic `kdmapper` / deleted-BYOVD artifact).
  - `launcher_error.error_forbidden_driver` / `launcher_error.error_unrecognized_blacklisted_driver` — Driver matches known vulnerable/cheat driver hashes or `pbrules.bin` section `0x10`/`0x11`.
  - `launcher_error.error_certificate_validation` / `error_certificate_revoked` — Validates `base.cer`, `base.bin`, and EAC code-signing certs via `CRYPT32` / `WINTRUST`.
- **Literal Pre-Flight Blacklist Strings (`easyanticheat_x64.unpacked.dll` `.rdata`):**
  - **Conflicting Anti-Cheats:** `BattlEye`, `ACE-BASE`, `EchoAC`, `MyhProt2`.
  - **Usermode Cheat / RE Tools:** `Cheat Engine`, `Xenos Injector`, `HideToolz`, `Global Hack`, `Iuebesks`, `Moonlight Engine`, `Process Hacker`.
  - **Kernel Debuggers / Rootkit Inspectors:** `WinDbg`, `LiveKD`, `PCHunter64`, `PowerTool X64`, `WIN64AST`, `Windows Kernel Explorer`, `WinD64`, `TermDD`, `BlEM`, `CAIs`.
  - **Vulnerable / Packet Drivers:** `CPU-Z`, `WinIO`, `RWDrv`, `WinPmem`, `WinDivert`.
  - **Exploit Signatures:** `"SMEP Bypass (B)"`, `"SMEP Bypass (C)"`.

---

## 2. Usermode Anti-Debug, Anti-VM & Anti-Dump (`easyanticheat_x64.unpacked.dll`)

These checks run **continuously** on randomized jitter timers (not just at init), feeding a cumulative suspicion score (`0x17xx` / `0x18xx`) rather than immediate client-side termination.

### 2.1 Continuous Anti-Debug Checks (11 Vectors)

```mermaid
flowchart LR
    T["Jittered Anti-Debug Loop"] --> PEB["PEB.BeingDebugged + NtGlobalFlag + Heap Flags"]
    T --> NTQ["NtQueryInformationProcess (DebugPort / DebugFlags / DebugObjectHandle)"]
    T --> CTX["GetThreadContext (Dr0..Dr3 HWBP)"]
    T --> RD["RDTSC NOP-Delta (Single-Step)"]
    T --> KD["SystemKernelDebuggerInformation"]
    T --> CONS["ThreadHideFromDebugger vs DebugPort Consistency"]
    T --> INST["ProcessInstrumentationCallback != 0"]
    PEB & NTQ & CTX & RD & KD & CONS & INST -->|"Score += Weight"| RPT["Flag 0x17xx -> Telemetry"]
```

| Check | Exact Mechanism | What It Catches |
| :--- | :--- | :--- |
| **`PEB.BeingDebugged`** | Reads `PEB + 0x02` | Standard attached usermode debugger (`x64dbg`, `WinDbg`). |
| **`NtGlobalFlag`** | Reads `PEB + 0xBC` (`0x70` = `FLG_HEAP_ENABLE_TAIL_CHECK \| FREE_CHECK \| VALIDATE_PARAMETERS`) | Process started under a debugger. |
| **Heap Flags** | `ProcessHeap.Flags` & `ForceFlags` | Debug heap allocations left active. |
| **`ProcessDebugPort`** | `NtQueryInformationProcess(hProc, 7, ...)` | Non-zero debug port (`-1` when debugged). |
| **`ProcessDebugFlags`** | `NtQueryInformationProcess(hProc, 31, ...)` | Zero value indicates active debugger. |
| **`ProcessDebugObjectHandle`** | `NtQueryInformationProcess(hProc, 30, ...)` | Non-null `DebugObject` kernel handle. |
| **Hardware Breakpoints** | `GetThreadContext(CONTEXT_DEBUG_REGISTERS)` + kernel `MOV reg, DRx` (`1,259` hits in driver Sec7) | Any non-zero `Dr0..Dr3` hardware breakpoint. |
| **`RDTSC` Single-Step Delta** | `rdtsc` before/after short `nop`/ALU sequence (`23` `.text` + `566` Sec7 hits in driver) | Interactive stepping / tracepoints. |
| **Kernel Debugger** | `NtQuerySystemInformation(0x23)` | Live kernel debugging (`KdDebuggerEnabled`). |
| **`ThreadHideFromDebugger` Consistency** | Compares `NtSetInformationThread(ThreadHideFromDebugger)` state against `ProcessDebugPort` | ScyllaHide / TitanHide partial spoofing mismatches. |
| **`ProcessInstrumentationCallback`** | `NtQueryInformationProcess(40)` (`!= 0`) | Usermode syscall instrumentation hooks (e.g., Nirvana hooking). |

### 2.2 Continuous Anti-VM Checks (8 Vectors)

| Check | Exact Mechanism | Target / Artifact |
| :--- | :--- | :--- |
| **`CPUID 0x1` Hypervisor Bit** | Checks `ECX[31]` (`27` `.text` + `83` Sec7 hits; also export `d` @ `0x1800208b6`) | Any unmasked hypervisor. |
| **`CPUID 0x40000000` Brand** | Reads `EBX:ECX:EDX` | `VMwareVMware`, `KVMKVMKVM\0\0\0`, `Microsoft Hv`, `XenVMMXenVMM`, `VBoxVBoxVBox`, `QEMU\0\0\0\0\0\0\0\0`, `TCGTCGTCGTCG`, `bhyve bhyve `. |
| **Registry Probes** | Queries installed guest additions | `VMware Tools`, `VBox Guest Additions`, `Hyper-V Integration Services`, `Parallels Tools`. |
| **Device & Pipe Probes** | `CreateFileW` / `NtOpenFile` | `\\.\VBoxMiniRdrDN`, `\\.\pipe\VBoxTrayIPC`, `\\.\vmci`, `\\.\prl_pci`. |
| **MAC OUI Prefix** | Checks adapter permanent MAC | `00:05:69`, `00:0C:29`, `00:50:56` (VMware); `08:00:27` (VBox); `00:03:FF` (Hyper-V); `00:1C:42` (Parallels). |
| **APIC ID Topology** | Inspects CPUID `0x0B` / `0x1F` APIC IDs | Hypervisors returning `0` or flat linear IDs instead of real core/thread topology. |
| **`CPUID 0x16` Frequency** | Queries base/max/bus MHz | Real modern CPUs return non-zero; many hypervisors return `0`. |
| **`CPUID` Timing Baseline** | `RDTSC` delta across `CPUID`/`INVD` vs cached native baseline | *Note:* Current EAC builds prioritize environmental/ACPI/SMBIOS/NIC consistency over strict `RDTSC` host-kernel timing (KVM passthrough setups that pass `al-khaser` + `VMAware` and spoof firmware/NIC often clear timing alone). |

### 2.3 Usermode Self-Defense & Anti-Dump

- **Clean `ntdll.dll` Disk Remap (`DllMain`):** Verified via Unicorn emulation (`trace_eac_exports.py`): `ZwQueryVirtualMemory` -> `ZwOpenFile(\SystemRoot\System32\ntdll.dll)` -> `ZwCreateSection(SEC_IMAGE)` -> `ZwMapViewOfSection` -> `ZwUnmapViewOfSection` to bypass usermode `ntdll` hooks.
- **PE Header Erasure & Re-encryption:** Erases DOS/NT headers post-map and re-encrypts dormant code pages.
- **Copy-on-Write (`PAGE_EXECUTE_WRITECOPY`) Traps:** Detects pages dirtied by usermode breakpoints or inline patches.

---

## 3. Memory, VAD & Process Injection Scanners (`scan_worker`, `GET_VAD`, `GET_MODULES`)

EAC's `scan_worker` (user-mode) and `ViMm` / `GET_VAD` (kernel-mode) cross-check **virtual memory ground truth** (`EPROCESS.VadRoot`) against **user-mode loader lists** (`PEB->Ldr`).

```mermaid
flowchart TD
    V1["Kernel: Walk EPROCESS.VadRoot (MMVAD)"] --> V2{"VAD Type?"}
    V2 -->|"VadImageMap (SEC_IMAGE)"| V3["Cross-check against PEB->Ldr + Loaded Module List"]
    V3 -->|"Missing from Ldr"| F1["Flag: Unlinked / Manual-Mapped Image (0x10xx)"]
    V3 -->|"Backing File Deleted / Tampered"| F2["Flag: Doppelgänging / Herpaderping / Phantom DLL"]
    V2 -->|"VadPrivate + PAGE_EXECUTE*"| V4["Compute 64 KB Shannon Entropy + Header Scan"]
    V4 -->|"RW at T -> RX at T+2s"| F3["Flag: Transient-Executable / Shellcode Loader"]
    V4 -->|"Entropy > 7.5 bits/byte"| F4["Flag: Packed/Encrypted Payload in Exec VAD"]
    V4 -->|"Suspicious Thread Start / APC"| F5["Inspect ETHREAD.Tcb.ApcState & StartAddress"]
```

### Complete Matrix of 14 Injection & Manipulation Detections

| # | Technique | Exact Detection Mechanism | Primary Signal / Tag |
| :-: | :--- | :--- | :--- |
| 1 | **Classic `LoadLibrary` DLL** | `PEB->Ldr` + `PsSetLoadImageNotifyRoutine` (`NtFL`) + `pbrules.bin` section `0x03` hash | `0x10xx` / `0x0010` |
| 2 | **Reflective DLL Injection** | `VadPrivate` executable allocation (`RWX`/`RX`) lacking `VadImageMap` backing + PE/MZ pattern or erased header | `0x10xx` / `0x0001` |
| 3 | **Manual DLL Mapping** | Unbacked executable memory in `VadRoot`, missing from `PEB->Ldr`, unlinked exception tables, high entropy | `0x10xx` / `0x0001` |
| 4 | **Process Hollowing** | Game `.text` CRC/SHA256 mismatch (`integrity_worker`) + `VadImageMap` dirty pages + `NtUnmapViewOfSection` | `0x14xx` / `0x0030` |
| 5 | **Process Doppelgänging** | `PsSetCreateProcessNotifyRoutineEx2` + `FltRegisterFilter` sees NTFS TxF transacted section with no committed disk file | `0x10xx` / `0x16xx` |
| 6 | **Process Herpaderping** | Image hash at `ACQUIRE_FOR_SECTION_SYNCHRONIZATION` (`Flt`) differs from post-rename/overwrite file on disk | `0x10xx` / `0x16xx` |
| 7 | **Phantom DLL Hollowing** | Legitimate `system32` DLL mapped as `SEC_IMAGE`, then `PAGE_EXECUTE_WRITECOPY` CoW-dirtied in memory vs disk baseline | `0x14xx` / `0x0030` |
| 8 | **Early Bird APC Injection** | `ETHREAD.Tcb.ApcState` queue walk before main thread resumes + `ETW-TI` `NtQueueApcThread` | `0x11xx` / `EtwB` |
| 9 | **Atom Bombing** | `GlobalAddAtom` + `NtQueueApcThread` targeting `GlobalGetAtomName` into RWX/code cave; caught by APC queue + ETW-TI | `0x11xx` / `EtwB` |
| 10 | **COM Hijacking** | `CmRegisterCallbackEx` (`CM*`) monitors `HKCU\Software\Classes\CLSID` + `NtFL` catches unexpected DLL loaded into game/launcher | `0x19xx` / `0x10xx` |
| 11 | **Shadow-Mapping (`SEC_IMAGE`)** | Cross-process `NtMapViewOfSection` logged by `ETW-TI` (`EtwB`) + VAD shared-section anomaly | `0x10xx` / `EtwB` |
| 12 | **Thread Hijacking** | `ETW-TI` `NtSetContextThread` cross-process + `RIP` pointing outside known `VadImageMap` bounds | `0x11xx` / `0x12xx` |
| 13 | **Ghost Writing** | Context manipulation (`SetThreadContext`) pushing ROP gadgets onto target stack; caught by `ETW-TI` + stack-unwind probe | `0x11xx` / `0x14xx` |
| 14 | **Memory-Mapped File Injection** | `VadMapped` executable view not backed by signed PE (`ImageInfo.Properties & 0x400 == 0`) | `0x10xx` / `0x0001` |

---

## 4. Hooking, Call-Stack Unwind & Integrity Checks (`integrity_worker`)

Runs continuously inside the protected game process to detect inline hooks, IAT/EAT detours, VEH handlers, and spoofed call stacks (`0x14xx`, tag `0x0030`).

| Check | Target / Scope | Exact Mechanism |
| :--- | :--- | :--- |
| **System DLL `.text` Diffing** | `ntdll`, `kernel32`, `kernelbase`, `user32`, `win32u`, `d3d11`, `d3d12`, `dxgi`, `gdi32`, `gdi32full` | Compares in-memory `.text` pages against EAC's bundled 16 KB clean baselines and disk `SEC_IMAGE` copies. |
| **Export Pointer Re-Resolution** | `NtOpenProcess`, `NtReadVirtualMemory`, `LdrLoadDll`, `NtCreateFile` | Walks PE export tables manually and compares resolved addresses against IAT/EAT entries to catch pointer-swap hooks. |
| **`KiUserCallbackDispatcher`** | `ntdll!KiUserCallbackDispatcher` | Verifies prologue bytes against clean baseline (detects kernel-to-user callback hijacking). |
| **VEH Chain Audit** | Process `LdrpVectorHandlerList` | Walks all registered `AddVectoredExceptionHandler` entries; flags handlers whose target address lies outside signed modules (catches HWBP/PAGE_GUARD exception hooks). |
| **Call-Stack / Frame Unwind** | `RtlCaptureStackBackTrace` + `.pdata` unwind | Walks stack frames during sensitive game/API calls; verifies every return address resides inside a valid `VadImageMap` module and reaches the expected game caller within `N` frames (catches return-address spoofing). |
| **Intel PT / LBR Abuse** | `IA32_DEBUGCTL` MSR (`0x1D9`) / LBR | Kernel probes check for unauthorized Last Branch Record / Processor Trace hijacking. |

---

## 5. Window, Overlay, Screen Capture & GPU Checks (`capture_worker`)

Targets external ESP overlays, transparent topmost windows, pixel/trigger bots, and CUDA/GPU memory readers (`0x13xx` / `0x1Bxx`, tags `0x0040` / `0x0060`).

```mermaid
flowchart TD
    W1["window_scanner: EnumWindows()"] --> W2["Match Class/Title vs pbrules.bin (0x20 / 0x21)"]
    W1 --> W3["Topmost + WS_EX_TRANSPARENT + WS_EX_LAYERED over Game Rect"]
    W1 --> W4["Check D3D11/D3D12 SwapChain Ownership (Tag 0x0040)"]
    W2 & W3 & W4 -->|"Suspicious Overlay"| CAP["capture_worker: DXGI OutputDuplication / Windows.Graphics.Capture"]
    CAP -->|"Encode JPEG/AVIF"| UP["Upload Frame (Tag 0x0060) -> Server Vision ML (ESP/Crosshair/Boxes)"]
    GPU["NvAPI_GetProcessList / GPU Sibling Audit"] -->|"CUDA/Compute Reader"| FLAG_G["Flag: GPU-Executed Cheat"]
```

- **Window & Overlay Enumeration (`0x0040`):** `EnumWindows` inspects every window overlapping Fortnite's client rect for `WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED`, ownerless D3D11/D3D12 swapchains (`has_d3d_swapchain`), or `pbrules.bin` section `0x20`/`0x21` class/title matches (e.g., Discord/NVIDIA/Steam overlay hijacks).
- **Frame Capture (`0x0060`):** Uses `IDXGIOutputDuplication` (and `Windows.Graphics.Capture` on Windows 11) on triggered sessions to capture desktop/composited frames, compress to JPEG/AVIF, and upload for server-side Vision ML (detecting drawn ESP boxes, snaplines, FOV circles, and radar overlays).
- **GPU Sibling-Process Audit:** Calls `NvAPI_GetProcessList` (and AMD/Intel equivalents) to spot external processes holding GPU/CUDA compute contexts alongside the game.

---

## 6. Input, Mouse Driver Chain & Behavioral Checks (`input_worker`)

Targets aimbots, triggerbots, recoil scripts, `kmbox`, Arduino/Teensy spoofed HIDs, and second-PC capture-card aim injection (`0x1Axx`, tags `0x0070` / `0x0090`).

| Check | Layer | Mechanism & What It Catches |
| :--- | :--- | :--- |
| **`WH_MOUSE_LL` + `RawInput` Telemetry** | Ring-3 (`0x0070`) | Logs per-tick `dX`/`dY`, sub-pixel distribution, `hDevice` handle consistency (`NULL` = synthetic `SendInput`/`mouse_event`), time-to-shot after snap, and absence of micro-jitter in recoil patterns. |
| **Mouse Driver Stack Walk** | Ring-0 (`0x0090`) | Walks `\Driver\MouseClass` (`mouclass.sys` / `mouhid.sys`) device stack (`AttachedDevice` / `MajorFunction[IRP_MJ_READ]`); flags unsigned/inline-hooked filter drivers (e.g., `Interception`, custom `Logitech`/`Razer` driver abuse, `pbrules.bin` section `0x80`). |
| **Behavioral ML Correlation** | Server-side | Combines client input telemetry (`0x0070`) with Fortnite server-authoritative player view-angle/hit-rate logs to catch external `kmbox`/capture-card setups over multiple matches. |

---

## 7. Ring-0 Callbacks, ETW-TI, Registry & Minifilter (`EasyAntiCheat_EOS.sys`)

All kernel callbacks are registered dynamically via the `0x1401bf566` SplitMix64 resolver and protected inside the `r12` context cage (`0x1c0`-byte frame).

```mermaid
flowchart TB
    subgraph KernelHooks["Ring-0 Monitoring & Prevention"]
        PS_P["PsSetCreateProcessNotifyRoutineEx2 (NtFB)"]
        PS_T["PsSetCreateThreadNotifyRoutine (NtFf)"]
        PS_L["PsSetLoadImageNotifyRoutine (NtFL)"]
        OB["ObRegisterCallbacks (Obtb, Alt 327530)"]
        CM["CmRegisterCallbackEx (CM*, Alt 327530)"]
        FLT["FltRegisterFilter (Minifilter)"]
        ETW["ETW-TI (EtwB: {F4E1897C-...})"]
        INV["DRIVER_LIST + CALLBACK_DUMP + SELF_CHECK"]
    end

    PS_P -->|"Pre-create veto / 8 crash values"| RING["Ring Buffer -> SHM"]
    PS_T -->|"ETHREAD.StartAddress outside VadImageMap"| RING
    PS_L -->|"Properties & 0x400 + First-N-Pages SHA256"| RING
    OB -->|"Strip PROCESS_VM_* / THREAD_SET_CONTEXT"| RING
    CM -->|"Veto 25 keys + Hide IFEO + Set RequireSignedAppInit_DLLs=1"| RING
    FLT -->|"8 MiB Read on Section Sync + Rename/Delete Block"| RING
    ETW -->|"8 Cross-Process/Exec Ops + Call Stack"| RING
    INV -->|"Unlinked Drivers, WDAC State, Callback Owners"| RING
```

### 7.1 Process, Thread & Image Callbacks (`NtFB`, `NtFf`, `NtFL`)

1. **`PsSetCreateProcessNotifyRoutineEx2` (`NtFB`):**
   - Classifies every spawning process via image hash + parent PID; can veto blacklisted tool launches pre-execution.
   - Records 8 distinct abnormal exit/crash telemetry values (`ErrRpt_GameCrashExitStatus`, etc.).
2. **`PsSetCreateThreadNotifyRoutine` (`NtFf`):**
   - Inspects `ETHREAD.StartAddress` on every new thread in the protected game process; flags start addresses in unbacked/private memory (`VadPrivate`) or outside signed modules; synchronizes per-thread state via `lock cmpxchg [record+0x4e8]`.
3. **`PsSetLoadImageNotifyRoutine` (`NtFL`):**
   - Inspects `ImageInfo.Properties & 0x400` (signed state), hashes first N pages (SHA-256), classifies `.sys` / `.dll` / `.ocx` extensions (`0x14030912d`), and flags unsigned DLLs loading from `System32` or known cheat modules.

### 7.2 Object Handle Stripping (`Obtb` — `ObRegisterCallbacks`, Altitude `327530`)

- Intercepts `OB_OPERATION_HANDLE_CREATE` and `OB_OPERATION_HANDLE_DUPLICATE` for `PsProcessType` and `PsThreadType`.
- **Stripped Process Rights:** `PROCESS_VM_READ` (`0x0010`), `PROCESS_VM_WRITE` (`0x0020`), `PROCESS_VM_OPERATION` (`0x0008`), `PROCESS_CREATE_THREAD` (`0x0002`), `PROCESS_DUP_HANDLE` (`0x0040`), `PROCESS_SUSPEND_RESUME` (`0x0800`), `PROCESS_TERMINATE` (`0x0001`).
- **Stripped Thread Rights:** `THREAD_SET_CONTEXT` (`0x0010`), `THREAD_GET_CONTEXT` (`0x0008`), `THREAD_SUSPEND_RESUME` (`0x0002`), `THREAD_TERMINATE` (`0x0001`).
- **Opener Logging:** Even when an external process is whitelisted (e.g., `lsass.exe`, `csrss.exe`) or uses handle duplication/elevation, EAC logs the opener PID/hash (`0x12xx`) to catch handle-hijack cheats.

### 7.3 Registry Callback (`CM*` — `CmRegisterCallbackEx`, Altitude `327530`)

- **Blocks 25 Persistence/Hijack Keys (`STATUS_ACCESS_DENIED`):** Protects `AppInit_DLLs`, `Image File Execution Options`, `AppCompatFlags`, `AeDebug`, `Winlogon`, `Run`/`RunOnce`, `EasyAntiCheat_EOS` service keys, and `Tpm\PlatformQuoteKeys`.
- **Virtualizes/Hides Values (`STATUS_OBJECT_NAME_NOT_FOUND`):** Hides debugger/shim keys from untrusted readers.
- **Policy Enforcement:** Synthesizes `RequireSignedAppInit_DLLs = 1` in-flight.
- **Firewall Rule Bypass:** Returns `STATUS_CALLBACK_BYPASS` for legitimate Windows Firewall block-rule queries while blocking tampering.

### 7.4 Filesystem Minifilter (`FltRegisterFilter`)

- **`IRP_MJ_CREATE`:** Monitors/blocks file opens against protected EAC/game files and logs suspicious `.sys` drops.
- **`IRP_MJ_SET_INFORMATION` (classes `10`, `11`, `65`, `72`):** Blocks rename/delete/disposition tampering of active game/EAC binaries (defeats Herpaderping/self-deleting BYOVDs).
- **`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`:** Reads up to **8 MiB** of any executable image being mapped as `SEC_IMAGE`, classifies `.sys/.dll/.ocx`, and hashes before execution begins.

### 7.5 Kernel `ETW-TI` (`EtwB` — `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`)

Subscribes via WHQL/PPL qualification to `Microsoft-Windows-Threat-Intelligence`, receiving `ntoskrnl`-emitted telemetry with **source process, target process, parameters, and kernel/user call stack** for 8 operations:
1. `NtAllocateVirtualMemory` (exec)
2. `NtProtectVirtualMemory` (to exec)
3. `NtMapViewOfSection` (exec)
4. `NtReadVirtualMemory` (cross-process)
5. `NtWriteVirtualMemory` (cross-process)
6. `NtSetContextThread` (cross-process)
7. `NtQueueApcThread` (cross-process)
8. `NtCreateThreadEx` (cross-process)

### 7.6 `DRIVER_LIST`, `CALLBACK_DUMP`, BYOVD & `SELF_CHECK`

- **`DRIVER_LIST`:** Walks `PsLoadedModuleList`, `MmUnloadedDrivers`, `PiDDBCacheTable`, and `BigPoolTable`; flags missing disk files (`error_deleted_driver`), wiped PE headers, and checks every loaded driver against the **WDAC Vulnerable Driver Blocklist** (`RTCore64.sys`, `GPC-U64.sys`, `ATSZIO64.sys`, `GDRV.sys`, `DBUTIL_2_3.sys`, `WinRing0*.sys`, `AsIO*.sys`, `EneIo.sys`, `NalDrv.sys` / `iqvw64e.sys` `\Device\Nal`, `AMDRyzenMasterDriver.sys`, `cpuz141.sys`/`cpuz149.sys`, `GLCKIO2.sys`, `HwRwDrv.sys`, `rzpnk.sys`, `piddrv64.sys`).
- **`CALLBACK_DUMP`:** Walks `nt!PspCreateProcessNotifyRoutine`, `PspCreateThreadNotifyRoutine`, `PspLoadImageNotifyRoutine`, `Ob*` callback lists, and `Cm*` lists; flags any callback pointer whose address falls outside a signed module in `PsLoadedModuleList` (catches manual-mapped rootkits registering callbacks).
- **`SELF_CHECK`:** Driver (`0x14092c398..0x14092e6ba`) hashes `.text`, verifies `ntoskrnl.exe` / `securekernel.exe` / `hvix64.exe` / `hvax64.exe` (`0x140309151..0x1403091b9`), and signs/verifies challenge responses using embedded `ECS1` ECDSA-P256 keys (`0x1402eaff0`, `0x1402fec70`) and 12 RSA SPKI keys (`0x14260f9b8..0x142613d17`).

---

## 8. DMA, PCIe, IOMMU, USB/HID & Hypervisor/Bootkit Probes (`Devi`, `UsbC`)

### 8.1 PCIe DMA & IOMMU (`Devi`)

```mermaid
flowchart TD
    D1["Devi: Read ACPI MCFG / DMAR / IVRS"] --> D2["Enumerate All PCI BDFs (HalGetBusDataByOffset / Pci.sys IRP)"]
    D2 --> D3["Check Command Reg Bit 2 (Bus Master Enable)"]
    D2 --> D4["Inspect VID/DID/Subsys + Cap List (0x34) + Ext Cap DSN (0x0003)"]
    D4 --> D5{"Anomalies?"}
    D5 -->|"Unspoofed Xilinx 0x10EE / Lattice 0x1204 / Altera 0x1172 / Class 0x058000"| F_DMA["Flag: Raw FPGA DMA Card"]
    D5 -->|"Spoofed NVMe: No MSI-X / Wrong BAR Size / No OS Block Device / Dup Subsys"| F_SP["Flag: Spoofed DMA Firmware"]
    D5 -->|"Master-Abort returns 0x00000000 vs 0xFFFFFFFF"| F_MA["Flag: FPGA Config-Space Latency/Abort Bug"]
    D1 -->|"DMAR/IVRS Disabled or KDP Off"| F_KDP["Telemetry: Weak/No IOMMU Isolation"]
```

- **Note on Config-Space Access:** `EasyAntiCheat_EOS.sys` has **0** `OUT 0xCF8 / IN 0xCFC` instructions; it queries PCI config space cleanly via `HalGetBusDataByOffset`, `\Driver\pci` (`IRP_MN_READ_CONFIG`), and ACPI `MCFG` ECAM MMIO.
- **PCIe Device Serial Number (`DSN`, Ext Cap `0x0003`):** Reads hardware EUI-64 directly from PCIe config space—cannot be spoofed from a standard Ring-0 driver without a hypervisor intercepting ECAM reads.

### 8.2 USB & External Aim Hardware (`UsbC`)

- Enumerates USB descriptors (`VID`, `PID`, `iSerialNumber`, `iProduct`, `bDeviceClass`) and USB-to-Serial bridges (`CH340`, `CP2102`, `FTDI`, `FT601`) used by **`kmbox B+`**, **`kmbox Net`**, **`Makcu`**, and **`Arduino/Teensy`** spoofed HIDs.
- Hashes **HID Report Descriptors** and scans Windows `USBSTOR` / `Enum\USB\VID_*` registry history.

### 8.3 Hypervisor, Bootkit & SMM Probes (`EasyAntiCheat_EOS.sys` Section 7)

Across `.text` and Section 7, `EasyAntiCheat_EOS.sys` contains **93 reachable Ring-0 hardware/CPU probes**:
- `CPUID` (`27` `.text` + `83` Sec7) — Hypervisor brand, APIC topology, `CPUID 0x16` frequency.
- `RDTSC` / `RDTSCP` (`23` `.text` + `566` Sec7) — Cycle deltas across `CPUID` and `INVD`/`WBINVD` (`23` `.text` + `702` Sec7).
- `RDMSR` / `WRMSR` (`24` `.text` + `150` Sec7) — `IA32_FEATURE_CONTROL` (`0x3A`), `IA32_TSC_ADJUST` (`0x3B`), `IA32_DEBUGCTL` (`0x1D9`), `IA32_LSTAR` (`0xC0000082`), `VM_CR`, `HV_X64_MSR_*`.
- `VMCALL` (`24` Sec7) — Probes custom/Hyper-V hypervisor interfaces.
- `MOV reg, CR0/CR3/CR4` (`64` `.text` + `5` Sec7) + `SIDT`/`SGDT` (`22` `.text` + `127` Sec7) + `SLDT`/`SMSW`/`STR` + `XGETBV` + `RDPMC` + `VMREAD` + `XBEGIN/XEND`.
- **Measured Boot & TPM PCRs:** Checks `PCR[0..8]` (especially `PCR[7]` for Secure Boot `DB/DBX/KEK/PK` tampering and `PCR[8]` for `winload.efi` bootkits), `WBCLColdboot`, and `BootEfiActiveSec`.

---

## 9. HWID Fingerprinting & Environmental Drift (`env_worker`, `SmBf`, `tbs.dll`)

EAC's `env_worker` re-reads hardware identifiers approximately **every 30 seconds** and diffs them against the **session-init snapshot** (`0x1Cxx` drift flag) to catch lazy init-only spoofers.

| Category | Exact Collection Paths & Anti-Spoof Cross-Checks | Spoof Difficulty |
| :--- | :--- | :--- |
| **TPM 2.0 (EK & Quotes)** | `tbs.dll` (`Tbsip_Submit_Command` `TPM2_GetCapability` / `TPM2_ReadPublic` @ `0x810eac00`), `Tpm\PlatformQuoteKeys`, `EacQuoteKey`, remote nonce-signed EK attestation validated by MS/Vendor PKI | **Near-Impossible** (Hardware-fused EK) |
| **SMBIOS (`SmBf`/`SmMm`)** | `GetSystemFirmwareTable('RSMB')` + `NtQuerySystemInformation(SystemFirmwareTableInformation)` + physical memory scan; checks `pbrules.bin` `0x70`/`0x71` filler blocklist (`"To be filled by O.E.M."`, `"Default string"`) | **High** (Must patch physical + cached copy) |
| **ACPI OEM IDs (34 Tables)** | Walks `XSDT`/`RSDT`, `DSDT`, `SSDT`, `DMAR`, `IVRS`, `MCFG`, `BGRT`, `TPM2`, `SLIC`, `MSDM`, `FPDT`, `OEM1..4`, `WSMT`, etc. | **High** |
| **Storage / NVMe / NTFS** | Direct cache-bypassing `IOCTL_STORAGE_QUERY_PROPERTY` & `IOCTL_STORAGE_PROTOCOL_COMMAND` (`EUI64`, `NGUID`, `NQN`) to `\Driver\stornvme`/`\Driver\disk`, WMI cross-check, `:lun=%llx`, `MBR:%08x`, `Part:%u`, `CD:%u`, `$MFT` entry 0, GPT GUIDs, SMART | **Medium-High** (Must filter every non-cached IOCTL) |
| **Permanent MAC (4 Paths)** | 1. NDIS `OID_802_3_PERMANENT_ADDRESS`<br>2. ARP table own-entry<br>3. `ExUuidCreate` / `ExAllocateUuids` node bytes<br>4. **PCIe Config Space DSN** (`0x0003`) | **Very High** (Path 4 requires Hypervisor) |
| **GPU & Monitor EDID** | `IDXGIAdapter::GetDesc1` (LUID), `NvAPI_GPU_GetVbiosVersionString` / vendor UUIDs, PCI config space VID/DID vs registry `Control\Video`, `DISPLAY\*\Device Parameters\EDID` | **Medium** |
| **RAM SPD & Audio** | `SMBIOS Type 17` + SMBus `RamSpdSerials`; `IMMDeviceEnumerator` audio endpoint GUIDs | **Medium** |
| **Windows Identity** | `MachineGuid`, `MachineSid`, `SqmClient\MachineId`, `InstallDate` vs `InstallTime` consistency, `ProductId`, `DigitalProductId` | **Low** (Must match 30s re-reads) |

---

## 10. Server-Pushed Rules (`pbrules.bin`), Hot-Push (`REMOTE_MODULE_LOAD`) & Enforcement

### 10.1 `pbrules.bin` Structure & Section Map

`pbrules.bin` is streamed from Epic's CDN, verified with **ECDSA-P256** (`ECS1`) + **SHA-256**, decompressed (Zstd `0x28B52FFD`), and parsed by section ID:

| Section ID | Contents | Target Component |
| :---: | :--- | :--- |
| `0x01` / `0x02` | Process name/path & parent-process rules | `NtFB` / `scan_worker` |
| `0x03` / `0x04` | DLL/module SHA-256 & PE signature rules | `NtFL` / `scan_worker` |
| `0x10` / `0x11` | Vulnerable/blacklisted driver hashes & device names | `DRIVER_LIST` / `Flt` |
| `0x20` / `0x21` | Overlay window class/title signatures | `window_scanner` |
| `0x30` | Memory byte-pattern signatures (`scan_worker`) | `scan_worker` |
| `0x70` / `0x71` | SMBIOS filler strings & fake BIOS version blocklist | `SmBf` / `env_worker` |
| `0x80` | Mouse/input filter driver & HID anomalies | `input_worker` / `UsbC` |

### 10.2 Dynamic Rotation & Enforcement

- **`tick & 7` Rotation & Feature-Flag Dial:** The flattened dispatcher (`0x18C0E6..0x18FE5D`) reads a per-session feature-flag bitmask pushed by the backend. Bypassing one check (`NtFL`) alters behavioral/telemetry baselines, causing the backend to enable stricter flags (`SmBf`, `WfpC`, `capture_worker`, or `REMOTE_MODULE_LOAD` `0x1Dxx` hot-pushed scanners) on the very next session.
- **Fortnite 8-Tier Enforcement:**
  1. **Kick** (Immediate match/client disconnect, e.g., unsigned driver or `error_kernel_dse`)
  2. **Soft Ban** (Temporary matchmaking restriction)
  3. **Shadow Ban** (Silent isolation into flagged matchmaking queues)
  4. **Account Hard Ban** (Permanent Fortnite account ban)
  5. **Platform Hard Ban** (Epic Games account-wide)
  6. **HWID Ban** (Multi-factor hardware combination hash across TPM/SMBIOS/Disk/MAC/GUID)
  7. **IP / Subnet Ban** (Correlated via `WfpC` / EOS session endpoints)
  8. **Payment / Fraud Ban** (Cross-linked to Epic store/billing)

---

## 11. Complete Memory Region Reference & Verification Matrix

This section documents **every memory region** across EAC's own binaries, the protected game process, Windows kernel space, physical/firmware tables, PCIe/GPU hardware, and CPU privileged registers—with **exact virtual addresses/offsets, Windows structures, and step-by-step verification flows**.

```mermaid
flowchart TB
    subgraph Self["11.1 EAC Self-Integrity Regions"]
        SYS_MEM["EasyAntiCheat_EOS.sys (.text / .rdata / .data / Sec7 Cage)"]
        DLL_MEM["easyanticheat_x64.unpacked.dll (.text / .data / Sec6) + b.dll"]
        IPC_MEM["Global\\EasyAntiCheat_EOSBin + Kernel Ring Buffer"]
    end

    subgraph R3Mem["11.2 Game Process Virtual Memory"]
        VAD["EPROCESS.VadRoot (VadImageMap / VadPrivate / VadMapped / CoW)"]
        MOD["PEB->Ldr + Game .text + 10 System DLLs (.text / IAT / EAT)"]
        TEB["TEB / Stack / .pdata Unwind / VEH List / ApcState"]
        KUSER["KUSER_SHARED_DATA (0x7FFE0000)"]
    end

    subgraph R0Mem["11.3 Kernel Memory & CPU State"]
        OSIMG["ntoskrnl.exe / securekernel.exe / hvix64.exe / hvax64.exe"]
        DRV["PsLoadedModuleList / MmUnloadedDrivers / PiDDBCacheTable / BigPool"]
        STACKS["\\Driver\\MouseClass / \\Driver\\stornvme / \\Driver\\disk Dispatch"]
        CPU["CR0/CR3/CR4 + PML4/PTEs + IDTR/GDTR + DR0..DR7 + MSRs"]
    end

    subgraph PhysMem["11.4 Physical, Firmware & Hardware Memory"]
        SMBIOS["Physical SMBIOS (RSMB) + 34 ACPI Tables (XSDT/DMAR/IVRS/MCFG)"]
        ECAM["PCIe ECAM Config Space (4 KiB/BDF, BARs, DSN 0x0003)"]
        TPM_MEM["TPM 2.0 EK / PCR[0..8] / WBCL"]
        GPU_MEM["DXGI/WGC Framebuffer + Swapchain + NvAPI Processes"]
    end

    SYS_MEM -->|"0x14092c398 Loop + Wdog"| VERIFY["Unified Integrity & Telemetry"]
    DLL_MEM -->|"integrity_worker (2s jitter)"| VERIFY
    IPC_MEM -->|"0x1020..0x1200 + AES-GCM"| VERIFY
    VAD & MOD & TEB & KUSER -->|"scan_worker + ViMm + ETW-TI"| VERIFY
    OSIMG & DRV & STACKS & CPU -->|"DRIVER_LIST + CALLBACK_DUMP + 93 Probes"| VERIFY
    SMBIOS & ECAM & TPM_MEM & GPU_MEM -->|"env_worker (30s) + Devi + capture_worker"| VERIFY
```

---

### 11.1 EAC Self-Integrity & IPC Memory Regions

#### A. `EasyAntiCheat_EOS.sys` (ImageBase `0x140000000`, `39,930,520` B)

| Memory Region | VA Span (`ImageBase = 0x140000000`) | Size | Key Sub-Regions / Anchors | How EAC Checks It |
| :--- | :--- | ---: | :--- | :--- |
| **`.text`** | `0x140001000..0x14026aee4` | `0x269ee4` | `DriverEntry` (`0x14026aeb8`), `__security_init_cookie` (`0x14026ae88`), API resolver (`0x1401bf566`, 26 callers), `201` CFF dispatchers (`>= 0x600` B, e.g., `0x1400ac8b7`), `11,772` cage bridges | **`DriverEntry` Self-Hash (`0x14092c398..0x14092e6ba`):** Executes ~1,029,000 basic blocks sequentially reading `.text` from `0x140001000+` via MBA-obfuscated arithmetic. **`Wdog` / `ScCB`:** Periodic runtime `.text` SHA-256 against `SELF_CHECK` challenge. |
| **`.rdata`** | `0x14026b000..0x140312924` | `0xa7924` | 45-tag manifest (`0x1402fe990..0x1402fea44`), 12 RSA SPKI blobs (`0x14260f9b8..0x142613d17`), 2 `ECS1` ECDSA-P256 keys (`0x1402eaff0`, `0x1402fec70`), `secp256r1` OID (`0x1402d059e`), `.ocx/.sys/.dll` (`0x14030912d..0x140309137`), OS image anchors (`0x14030913c..0x1403091a4`) | Read-only; covered by image-wide integrity checks; `ECS1` and RSA SPKI keys verify `pbrules.bin`, `REMOTE_MODULE_LOAD` payloads, and `SELF_CHECK` responses. |
| **`.data`** | `0x140313000..0x140363d00` | `0x50d00` | Security cookie (`0x140313188`), dynamic API pointer tables (`0x140307fe0`, `0x140304298`, `0x140317fe0`, `0x14031b5b0`), encrypted telemetry state | Initialized at boot by `0x1400c54e0`, `0x140165ea0`, `0x14021765f`; pointers stored masked and unmasked per-callsite via unique 64-bit `imul`/`xor` constants. |
| **Section 6 (unnamed)** | `0x140371000..0x140378a00` | `0x7a00` | Cage trampoline helpers | Executable helper stubs bridging `.text` and Section 7. |
| **Section 7 (unnamed)** | `0x140379000..0x142652000` | `0x22d9000` | `save_ctx` (`0x140379005`), `restore_ctx` (`0x14037912d`), Image B (`0x140379313..0x14046666d`, `4,041` `.pdata` funcs), `11,291` VM→native call gates, `r12` `0x1c0`-byte context cage | Protected by `r12` context virtualization + MBA arithmetic; contains `93` reachable hardware/CPU probes (`CPUID`, `RDTSC`, `RDMSR`, `INVD`, `VMCALL`, `DRx`). |
| **`.pdata`** | `0x142652000..0x142663000` | `0x11000` | `5,545` `RUNTIME_FUNCTION` entries (`1,503` `.text` + `4,041` Image B) | Used by kernel SEH/unwind; also implicitly validates control-flow integrity. |

#### B. `easyanticheat_x64.unpacked.dll` (`a.dll`, ImageBase `0x180000000`, `32,524,216` B) & `eac_usermode_<Random>.dll` (`b.dll`)

| Memory Region | VA Span / Location | Size | Key Sub-Regions / Anchors | How EAC Checks It |
| :--- | :--- | ---: | :--- | :--- |
| **`a.dll` `.text`** | `0x180001000..0x1800e708a` | `0xe608a` | `DllMain` (`0x18002f359`), PEB `ntdll.dll` walker (`0x18001ae5a`), API resolver (`0x18001aae3`), exports `a` (`0xc56a7`), `b` (`0xc5702`), `c` (`0xc572e`), `d` (`0x208aa`), `e` (`0xc575a`) | `DllMain` maps a **clean copy of `ntdll.dll` from disk** (`ZwQueryVirtualMemory` → `ZwOpenFile` → `ZwCreateSection` → `ZwMapViewOfSection` → `ZwUnmapViewOfSection`) before creating a private heap (`RtlCreateHeap`). |
| **`a.dll` `.rdata`** | `0x1800e8000..0x18010056c` | `0x1856c` | `659` strings (`launcher_error.*`, `setup_error.*`, `game_error.*`, pre-flight tool/BYOVD blacklist, TLS 1.2 cipher suites/curves, Oodle codecs) | Read-only configuration & error table. |
| **`a.dll` `.data`** | `0x180101000..0x181e92070` | `0x1d91070` | ~29.3 MiB encrypted runtime state & Oodle/rule buffers | Decrypted on demand by caged handlers. |
| **`a.dll` Section 6** | `0x181e99000..0x181f4b000` | `0xb2000` | `r12` context cage (`0x190`-byte frame shifted via `movups xmm0, [r12 + rcx]`) | Protects exports `a`, `b`, `c`, `e` against static analysis and inline hooking. |
| **`b.dll` (Manual-Mapped)** | `VadPrivate` / unlinked exec region inside game process | ~24 MiB | **Zero IAT imports**, 5 ordinal-only exports, 7 worker threads (`scan`, `pipe`, `telemetry`, `integrity`, `input`, `capture`, `env`) | **`verify_own_integrity_first_tick()`** at `BeginSession` + **`integrity_worker`** (~2s jittered) hashes its own `.text` pages against expected digests; PE headers erased post-map. |
| **`EasyAntiCheat_EOS.exe`** | `0x400000..0x5020d4` | ~1.04 MB | `.text` (`0x401000`), `.rdata` (`0x4b0000`: `Tpm` `0x4b17e6`, `AntiCheat.` `0x4b0a31`, `sdkevents` `0x4b08a9`, `eteventstream` `0x4b0958`), `.data` (`0x4d2000`) | Authenticode-signed by Epic; verified by `CRYPT32`/`WINTRUST` before `StartServiceW`. |
| **Shared IPC Memory** | `Global\EasyAntiCheat_EOSBin` + Kernel Ring Buffer | Variable | `0x1020..0x1099` container (`{1,2,1,0x6C}`, `ctx+0x50` payload), `0x24F360..0x24F3AF` (`0x378` marker), `EOSEvent{Driver,Game,Module}` | Envelopes checked for magic/bounds (`0x80004..0x90006` error space); named pipe frames (`'EACP'`) authenticated with **AES-128/256-GCM** (16-byte tag + CRC32). |

---

### 11.2 Game Process Virtual Memory Regions (`FortniteClient-Win64-Shipping.exe`)

```mermaid
flowchart TD
    SCAN["scan_worker (2s) / ViMm / integrity_worker (2s jittered)"] --> VAD_WALK["Walk EPROCESS.VadRoot (AddressCreationLock)"]
    SCAN --> MOD_CHK["Verify Game .text + 10 System DLLs + PEB->Ldr"]
    SCAN --> THR_CHK["Walk TEB / Stacks / .pdata Unwind / VEH / ApcState"]

    VAD_WALK -->|"VadImageMap not in PEB->Ldr"| F_UNLINK["Flag 0x10xx: Unlinked / Manual-Mapped DLL"]
    VAD_WALK -->|"VadPrivate + PAGE_EXECUTE*"| F_PRIV["Entropy > 7.5 or MZ/Stub -> Shellcode (0x10xx)"]
    VAD_WALK -->|"RW at T -> RX at T+2s"| F_TRANS["Flag 0x10xx: Transient Executable Flip"]
    VAD_WALK -->|"VadMapped + PAGE_EXECUTE*"| F_MAP["Flag 0x10xx: Mapped View Code Injection"]
    VAD_WALK -->|"CoW Dirty / PAGE_NOACCESS"| F_COW["Check Phantom DLL Hollowing / Page-Enc"]

    MOD_CHK -->|"16 KB .text Diff / IAT-EAT Re-Resolve"| F_HOOK["Flag 0x14xx (0x0030): Hook / Hollowing"]
    THR_CHK -->|"Frame leaves module / Unwind fail / Non-signed VEH"| F_STK["Flag 0x11xx / 0x14xx: Call-Stack Spoof / VEH"]
```

| Memory Region | Exact Reference / Structure | How EAC Checks It | Flag / Telemetry |
| :--- | :--- | :--- | :--- |
| **`VadImageMap` (`SEC_IMAGE`)** | `EPROCESS.VadRoot` (`MMVAD` where `VadType == 2`), `Subsection -> ControlArea -> FilePointer` | 1. Kernel `ViMm` (`GET_VAD`) acquires `EPROCESS.AddressCreationLock` and walks the AVL tree.<br>2. Compares `[StartingVpn..EndingVpn]` against `PEB->Ldr` (`InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList`).<br>3. Missing from `Ldr` → **Unlinked / Manual-Mapped Image**.<br>4. Verifies `FileObject` still exists on disk and matches in-memory hash (catches **Doppelgänging / Herpaderping**). | `0x10xx` (`0x0021` VAD info + `0x0020` Module info) |
| **`VadPrivate` (`MEM_PRIVATE`, Exec)** | `MMVAD` where `PrivateMemory == 1` and `Protection & (PAGE_EXECUTE \| RX \| RWX \| WCX)` | 1. Flags any executable private allocation not belonging to EAC's own JIT/agent.<br>2. Computes **Shannon entropy** over 64 KB blocks (`6.0–6.5` = normal code; `> 7.5` bits/byte = packed/encrypted cheat).<br>3. Scans for `MZ`/`PE` headers and `pbrules.bin` section `0x30` reflective-loader patterns.<br>4. **Transient-Exec Detector:** Diffs two VAD snapshots 2s apart; any region that flipped `RW` → `RX` is flagged. | `0x10xx` (`0x0021`) |
| **`VadMapped` (`MEM_MAPPED`, Exec)** | `MMVAD` where `VadType == 0` (`SEC_COMMIT`/`SEC_RESERVE`) with `PAGE_EXECUTE*` | Catches `CreateFileMapping` + `NtMapViewOfSection` code injection lacking `SEC_IMAGE` signing metadata (`ImageInfo.Properties & 0x400 == 0`). | `0x10xx` (`0x0021`) |
| **`PAGE_EXECUTE_WRITECOPY` (CoW) & `PAGE_NOACCESS`** | `MMVAD` protection + PTE `CopyOnWrite` / `Dirty` bits | Detects **Phantom DLL Hollowing** (legitimate `system32` `SEC_IMAGE` dirtied in-place) and monitors Fortnite's own `.text` `PAGE_NOACCESS` 500-page decryption trampoline (`KiUserExceptionDispatcher`). | `0x14xx` (`0x0030`) |
| **Game & Overlay Module `.text`** | `FortniteClient-Win64-Shipping.exe`, `EOSSDK-Win64-Shipping.dll`, `graphics-hook64.dll` (OBS trampoline check) | `integrity_worker` (~2s jittered) hashes `.text` sections against `rules.bin` / session-init digests; catches **Process Hollowing**, inline hooks, and `graphics-hook64.dll + 0x42DC8` trampolines. | `0x14xx` (`IntegrityViolation`) |
| **10 System DLL `.text` + IAT/EAT** | `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `user32.dll`, `win32u.dll`, `d3d11.dll`, `d3d12.dll`, `dxgi.dll`, `gdi32.dll`, `gdi32full.dll` | 1. Compares in-memory `.text` (and first ~16 KB) against **bundled clean baselines** (bypassing `\KnownDlls` poisoning).<br>2. Re-resolves exports (`NtOpenProcess`, `NtReadVirtualMemory`, `LdrLoadDll`, `NtCreateFile`) and compares against IAT/EAT.<br>3. Verifies `ntdll!KiUserCallbackDispatcher` prologue bytes. | `0x14xx` (`0x0030`) |
| **PEB & Process Heap** | `GS:[0x60]` (`PEB`), `PEB+0x02` (`BeingDebugged`), `PEB+0xBC` (`NtGlobalFlag`), `ProcessHeap.Flags/ForceFlags` | Continuous usermode anti-debug loop checks debug flags and cross-checks `PEB->Ldr` module list against `GET_MODULES` / `GET_VAD`. | `0x17xx` / `0x10xx` |
| **VEH List (`LdrpVectorHandlerList`)** | Process global Vectored Exception Handler doubly-linked list in `ntdll.dll` `.data` | Walks every registered `AddVectoredExceptionHandler` entry and checks whether the decoded handler pointer resides inside a signed `VadImageMap` module (catches `PAGE_GUARD`/HWBP exception hooks). | `0x14xx` |
| **Thread Stacks, `.pdata` Unwind & `ApcState`** | `RSP`/`RBP` frames, `.pdata` `RUNTIME_FUNCTION`, `ETHREAD.StartAddress`, `ETHREAD.Tcb.ApcState` | 1. `NtFf` (`PsSetCreateThreadNotifyRoutine`) + `thread_scanner` verify `ETHREAD.StartAddress` is inside a whitelisted `VadImageMap`.<br>2. `ApcState` queue walk catches queued Early Bird / Atom Bombing APCs.<br>3. `RtlCaptureStackBackTrace` unwind probes verify return addresses match valid `.pdata` prologues and do not leave the expected game module within `N` frames (catches return-address spoofers). | `0x11xx` / `0x14xx` |
| **`KUSER_SHARED_DATA`** | `0x7FFE0000` (User R/O) / `0xFFFFF78000000000` (Kernel R/W) | Reads OS build (`+0x260..+0x26C`), `KdDebuggerEnabled` (`+0x2D4`), and system time/tick counters for pre-flight and timing baselines. | Pre-flight / `0x17xx` |

---

### 11.3 Kernel-Mode Memory Regions & CPU Privileged State (`EasyAntiCheat_EOS.sys`)

| Memory Region | Exact Reference / Structure | How EAC Checks It | Flag / Telemetry |
| :--- | :--- | :--- | :--- |
| **Core OS Kernel Images** | `\SystemRoot\System32\ntoskrnl.exe` (`0x14030913c`), `securekernel.exe` (`0x14030915e`), `hvix64.exe` (`0x140309184`), `hvax64.exe` (`0x1403091a4`) | `NtFL` (`PsSetLoadImageNotifyRoutine`) + `SELF_CHECK` verify image paths, Authenticode/WHQL signatures, and `.text` integrity; triggers `error_kernel_modified` if patched. | `0x15xx` / `error_kernel_modified` |
| **`PsLoadedModuleList` & `KLDR_DATA_TABLE_ENTRY`** | Kernel loaded driver list (`DRIVER_LIST` IOCTL) | Walks every loaded driver; verifies backing `.sys` exists on disk (`error_deleted_driver`), checks PE header validity, Authenticode cert thumbprint, `pbrules.bin` (`0x30..0x32`), and **WDAC Vulnerable Driver Blocklist** (`RTCore64.sys`, `iqvw64e.sys` `\Device\Nal`, `DBUTIL_2_3.sys`, etc.). | `0x15xx` (`0x0050`) |
| **`MmUnloadedDrivers` & `PiDDBCacheTable`** | Kernel unloaded-driver ring buffer & PnP driver cache | Scans for recently unloaded BYOVD loaders (`kdmapper`, `drvmap`, `iqvw64e.sys`) that wiped themselves after manual-mapping a cheat driver. | `0x15xx` (`0x0050`) |
| **Kernel Pool (`BigPoolTable` / NonPagedPool)** | Large executable kernel pool allocations (`ExAllocatePool*`) | Identifies executable kernel allocations not backed by any entry in `PsLoadedModuleList` (manual-mapped kernel cheats). | `0x15xx` |
| **Kernel Callback Arrays (`CALLBACK_DUMP`)** | `nt!PspCreateProcessNotifyRoutine`, `PspCreateThreadNotifyRoutine`, `PspLoadImageNotifyRoutine`, `Ob*` & `Cm*` callback lists | Walks all registered kernel callbacks; checks whether each callback function pointer falls inside a signed module in `PsLoadedModuleList`. Any pointer in unbacked pool → manual-mapped rootkit. | `0x15xx` (`0x00A0`) |
| **Device & Driver Dispatch Stacks** | `\Driver\MouseClass` (`mouclass.sys`/`mouhid.sys`), `\Driver\stornvme`, `\Driver\disk`, `\Driver\storport` | Walks `DriverObject->MajorFunction[]` and `DeviceObject->AttachedDevice` chain; verifies dispatch pointers reside inside signed driver `.text` bounds (catches input filters & disk-serial spoofers). | `0x1Axx` (`0x0090`) / `0x1Cxx` |
| **Paging Structures (`CR3` / PML4 / PTEs)** | `CR0` (`WP`), `CR3` (`DirectoryTableBase`), `CR4` (`SMEP`/`SMAP`/`VMXE`), `64` `.text` + `5` Sec7 `MOV CRx` | Verifies `CR0`/`CR4` security bits and `EPROCESS.DirectoryTableBase`; Bugcheck Reason 2 handler computes paging self-map base, inspects present/large-page PTEs, reloads `CR3`, and walks 4 KiB pages. | `0x15xx` / `0x18xx` |
| **IDT & GDT (`IDTR` / `GDTR`)** | `SIDT` / `SGDT` (`22` `.text` + `127` Sec7 hits), `SLDT` / `STR` | Reads `IDTR`/`GDTR` base and limit; verifies interrupt/descriptor tables reside within `ntoskrnl.exe` / `hal.dll` and haven't been hooked or shadowed. | `0x18xx` |
| **Debug Registers (`DR0..DR7`)** | `MOV reg, DRx` (`12` `.text` + `1,259` Sec7 hits) + `GetThreadContext` | Sweeps kernel and user thread contexts for active hardware breakpoints (`Dr0..Dr3 != 0`). | `0x17xx` |
| **Model-Specific Registers (MSRs)** | `RDMSR` / `WRMSR` (`24` `.text` + `150` Sec7 hits) | Reads `IA32_FEATURE_CONTROL` (`0x3A`), `IA32_TSC_ADJUST` (`0x3B`), `IA32_DEBUGCTL` (`0x1D9`, LBR/Intel PT), `IA32_LSTAR` (`0xC0000082`), `VM_CR` (`0xC0010114`), `HV_X64_MSR_*`. | `0x18xx` / `0x14xx` |

---

### 11.4 Physical, Firmware, PCIe & GPU Memory Regions

| Memory / Hardware Region | Exact Reference / Access Path | How EAC Checks It | Flag / Telemetry |
| :--- | :--- | :--- | :--- |
| **Physical SMBIOS Table (`RSMB`)** | `MmMapIoSpace` (physical memory) + `ExpQuerySystemFirmwareTable` + `GetSystemFirmwareTable('RSMB')` | `SmBf`/`SmMm`/`SmMs` + `env_worker` (~30s) compare live physical SMBIOS against cached boot copy and `pbrules.bin` `0x70`/`0x71` filler blocklist (`"To be filled by O.E.M."`, `"Default string"`). | `0x1Cxx` (`0x0080`) |
| **ACPI Tables (34 Tables)** | `XSDT` / `RSDT` root pointers → `DSDT`, `SSDT`, `DMAR`, `IVRS`, `MCFG`, `BGRT`, `TPM2`, `SLIC`, `MSDM`, `FPDT`, `OEM1..4`, `WSMT`, etc. | Walks ACPI OEM IDs/Table IDs for firmware fingerprinting; parses `DMAR` (VT-d) and `IVRS` (AMD-Vi) for Kernel DMA Protection / IOMMU enforcement. | `0x1Cxx` (`0x0080`) |
| **PCIe ECAM Config Space (`MCFG`)** | `4,096` bytes per BDF via ACPI `MCFG` MMIO, `HalGetBusDataByOffset`, `\Driver\pci` `IRP_MN_READ_CONFIG` (**0** `0xCF8/0xCFC` scans) | `Devi` audits Command Reg bit 2 (`Bus Master Enable`), VID/DID/Subsys (`0x00..0x2E`), Cap List (`0x34`, MSI-X), BARs (`0x10..0x24`), Master-Abort (`0xFFFFFFFF` vs `0x00000000`), and **Extended Cap `0x0003` (DSN / EUI-64)** for DMA cards & permanent MACs. | `0x1Cxx` / DMA Flag |
| **TPM 2.0 NV / PCRs / WBCL** | `tbs.dll` / `tbs.sys` (`TPM2_GetCapability` / `TPM2_ReadPublic` @ `0x810eac00`), `PCR[0..8]`, `WBCLColdboot` | Captures hardware-fused EK/AIK nonce-signed quotes (`EacQuoteKey`) validated by MS/Vendor PKI; checks `PCR[7]` (Secure Boot `DB/DBX/KEK/PK`) and `PCR[8]` (`winload.efi`) for UEFI bootkit drift. | `0x1Cxx` (`0x0080`) |
| **NVMe / Storage / NTFS `$MFT`** | Direct non-cached `IOCTL_STORAGE_QUERY_PROPERTY` & `IOCTL_STORAGE_PROTOCOL_COMMAND` (`EUI64`, `NGUID`, `NQN`), `$MFT` entry 0, GPT GUIDs | Bypasses Windows storage cache on every 30s `env_worker` tick and cross-checks WMI vs direct `\Driver\stornvme`/`\Driver\disk` IOCTLs. | `0x1Cxx` (`0x0080`) |
| **GPU Framebuffer & Swapchains** | `IDXGIOutputDuplication`, `Windows.Graphics.Capture`, `NvAPI_GetProcessList`, D3D11/D3D12 swapchains | `capture_worker` grabs composited frames (`0x0060`) for server Vision ML (ESP/crosshairs); checks ownerless D3D swapchains (`0x0040`) and sibling CUDA/compute GPU processes. | `0x13xx` / `0x1Bxx` |
| **Hypervisor EPT/NPT & SMRAM** | Host EPT/NPT read-vs-execute split pages; Ring `-2` `SMRAM` | Not directly readable from Ring-0; EAC probes indirectly via `93` Ring-0 CPU/MSR/VM instructions (`CPUID`, `RDTSC`, `INVD`, `VMCALL`, `IA32_TSC_ADJUST`, `APIC` topology) and `PCR[0..1]`/`PCR[7]` firmware drift. | `0x18xx` (`0x0030`) |
