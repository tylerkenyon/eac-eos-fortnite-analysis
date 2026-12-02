# 03. Kernel Callbacks, Integrity Checks, and Ring-0 Enforcement

> **Scope:** Complete breakdown of the kernel-mode monitoring, callback registration, self-integrity verification, and telemetry subsystems inside [EasyAntiCheat_EOS.sys](file:///T:/EAC%20Reversal/01_Service_and_Driver/EasyAntiCheat_EOS.sys).

---

## 1. The 45-Tag Kernel Module Manifest (`0x1402fe990`)

In `.rdata` at `VA 0x1402fe990` (extracted by [extract_tables.py](file:///T:/EAC%20Reversal/Analysis/extract_tables.py)), `EasyAntiCheat_EOS.sys` embeds a 45-entry 4-byte ASCII telemetry/module tag table:

| Category | Module Tags | Suspected Subsystem / Responsibility |
| :--- | :--- | :--- |
| **Registry / Config** | `CM11`, `CM13`, `CM16`, `CM17`, `CM20`, `CM25`, `CM26`, `CM27`, `CM28`, `CM29`, `CM31`, `CM32`, `CMAl`, `CMCa`, `CMSb`, `CMSc` | Configuration Manager (`CmRegisterCallbackEx`) & registry integrity/spoofer checks. |
| **Filesystem / Minifilter** | `ClfC`, `ClfI`, `ClfO`, `Clfs`, `NtFB`, `NtFf`, `NtFL`, `Ntf0`, `Nhfs` | `FLTMGR.SYS` minifilter (`FltRegisterFilter`), NTFS/CLFS driver dispatch & hook checks. |
| **Memory & Virtualization** | `ViMm`, `SmBf`, `SmMm`, `SmMs` | Virtual memory (`Mm*` / physical page / VAD / pool scanning) & SMBIOS (`Sm*`) checks. |
| **Hardware / Bus / USB** | `Devi`, `UsbC`, `PcSi`, `Dcdd` | Device objects (`\Device\*`), USB controllers (`kmbox`/HID), PCIe/device enumeration. |
| **Network (WFP)** | `WfpC`, `WfpS` | Windows Filtering Platform client/server callouts & NDIS/TCPIP inspection. |
| **Kernel Objects & ETW** | `Obtb`, `EtwB`, `Wdog`, `Cont`, `UdMI`, `Uref`, `Uswd`, `WDIs`, `Plcl`, `ScCB` | `ObRegisterCallbacks` (`Obtb`), ETW blocking/telemetry (`EtwB`), Watchdog (`Wdog`), System Callbacks (`ScCB`). |

---

## 2. Ring-0 Architecture & Monitoring Loops

```mermaid
flowchart LR
    subgraph Ring0["EasyAntiCheat_EOS.sys (Ring-0)"]
        DE["DriverEntry (0x14026aeb8)"] --> INIT[".data Init & Self-Hash (0x14092c398)"]
        INIT --> CB["Kernel Callbacks"]
        INIT --> W5["5-Second Worker Thread"]
        INIT --> W30["30-Second Worker Thread"]

        subgraph CB["Registered OS Callbacks"]
            OB["ObRegisterCallbacks: Strip PROCESS_VM_READ/WRITE"]
            PS["PsSetCreateProcess/ThreadNotifyRoutine"]
            IM["PsSetLoadImageNotifyRoutine: DLL/Driver Load"]
            CM["CmRegisterCallbackEx: Registry Tamper"]
            FLT["FltRegisterFilter: File/Driver Mapping"]
        end

        subgraph W5["Fast Loop (5s)"]
            S1["SELF_CHECK Heartbeat"]
            S2["Game Handle & Thread Context Checks"]
            S3["VAD / Executable Unbacked Memory Scan"]
        end

        subgraph W30["Deep Scan Loop (30s)"]
            D1["System Thread Stack Walk (Unbacked RIP)"]
            D2["BigPool / MmUnloadedDrivers / PiDDBCache"]
            D3["PCIe Config Space & DMA Checks"]
            D4["Hypervisor / HVCI / KPP / DSE Verification"]
        end
    end

    W5 -->|"Global\\EasyAntiCheat_EOSBin"| UM["easyanticheat_x64.eac"]
    W30 -->|"ECDSA-P256 Signed Packet"| UM
```

---

## 3. Core Kernel Protection Mechanisms

### 3.1 Handle Stripping (`ObRegisterCallbacks` / `Obtb`)
- Registers `OB_CALLBACK_REGISTRATION` for `PsProcessType` and `PsThreadType`.
- On `OB_OPERATION_HANDLE_CREATE` or `OB_OPERATION_HANDLE_DUPLICATE` targeting the protected Fortnite process (`FortniteClient-Win64-Shipping_EAC_EOS.exe`), strips `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`, and `THREAD_SET_CONTEXT` unless the caller is a whitelisted system process (e.g., `csrss.exe`, `lsass.exe`, `EasyAntiCheat_EOS.exe`).

### 3.2 Thread & Image Monitoring (`PsSetCreateThreadNotifyRoutine` / `PsSetLoadImageNotifyRoutine`)
- **Thread Creation:** Flags remote thread injection (`CreateRemoteThread`) and validates that new kernel threads (`PsIsSystemThread`) start within a valid, signed module's `.text` section rather than unbacked pool memory (manual-mapped drivers).
- **Image Load:** Logs every `.dll` and `.sys` mapped into the game or kernel; cross-references against blacklisted vulnerable drivers (`launcher_error.error_forbidden_driver` / `unrecognized_blacklisted_driver` seen in `easyanticheat_x64.unpacked.dll`).

### 3.3 Kernel Self-Integrity & Code-Signing Verification
- **Self-Hash Loop (`0x14092c398..0x14092e6ba`):** Observed directly during Unicorn emulation of `DriverEntry` in [fast_trace.py](file:///T:/EAC%20Reversal/Analysis/fast_trace.py) — hashes ~1.03M blocks across `.text` immediately on boot to detect inline hooks or byte patches.
- **OS Kernel & Hypervisor Checks:** `.rdata` explicitly references `\SystemRoot\System32\ntoskrnl.exe`, `\SystemRoot\System32\hvix64.exe`, and `\SystemRoot\System32\hvax64.exe` (`0x14030913c..0x1403091a4`). The driver maps/reads these images from disk to compare `.text` against in-memory kernel/hypervisor code (detecting SSDT/IRP hooks, `ntoskrnl` patches, and DSE/KPP tampering).
- **KPP / DSE / KD Checks:** Verified by `easyanticheat_x64.unpacked.dll` violation strings:
  - `Easy Anti-Cheat cannot run if Kernel Debugging is enabled` (`KdDebuggerEnabled` / `KdDebuggerNotPresent`)
  - `Easy Anti-Cheat cannot run if Driver Signature Enforcement has been disabled` (`ci.dll!g_CiOptions`)
  - `Patched Windows boot loader detected. (Kernel Patch Protection disabled)`

### 3.4 Cryptographic Packet Signing
- `.rdata` embeds two identical 72-byte `BCRYPT_ECCPUBLIC_KEY` (`ECS1`, 256-bit ECDSA P-256) blobs at `0x1402eaff0` and `0x1402fec70`.
- Kernel telemetry and `SELF_CHECK` responses are signed/verified using ECDSA-P256 so a usermode emulator cannot forge kernel attestation responses without the private key or patching the verification key.
