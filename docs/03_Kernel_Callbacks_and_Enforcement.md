# 03 — Ring-0 Callbacks, Minifilter, Registry Policy & Enforcement

`EasyAntiCheat_EOS.sys` (`39,930,520` B) registers **only official Windows kernel callback interfaces** (no SSDT hooks, no inline `ntoskrnl.exe` patches, no IDT/GDT tampering) and layers a `r12`-caged policy engine and 45-module manifest on top.

```mermaid
flowchart TB
    subgraph Callbacks["Registered Kernel Surfaces (Altitude 327530)"]
        PS_P["PsSetCreateProcessNotifyRoutineEx2 (NtFB)"]
        PS_T["PsSetCreateThreadNotifyRoutine (NtFf)"]
        PS_I["PsSetLoadImageNotifyRoutine (NtFL)"]
        OB["ObRegisterCallbacks: Process & Thread (Obtb)"]
        CM["CmRegisterCallbackEx: Pre-Set / Pre-Query / Pre-Open (CM*)"]
        FLT["FltRegisterFilter: CREATE / SET_INFO / ACQUIRE_SECTION"]
        ETW["EtwRegister: Microsoft-Windows-Threat-Intelligence (EtwB)"]
        BUG["KeRegisterBugCheckReasonCallback (2 Reason Handlers)"]
    end

    subgraph Policy["Protected Policy & Enforcement"]
        DENY["STATUS_ACCESS_DENIED (25 Registry Keys, Exec Mapping)"]
        BYPASS["STATUS_CALLBACK_BYPASS (Firewall Block Rules, RequireSignedAppInit_DLLs)"]
        HIDE["STATUS_OBJECT_NAME_NOT_FOUND (IFEO, AeDebug, AppCompat, AppInit)"]
        STRIP["Access Mask Strip (VM_READ/WRITE/OP, CREATE_THREAD, DUP_HANDLE)"]
        TEL["Telemetry & VAD/Driver Correlation -> Session Report"]
    end

    PS_P & PS_T & PS_I & ETW & BUG --> TEL
    OB --> STRIP & TEL
    CM --> DENY & BYPASS & HIDE
    FLT --> DENY & TEL
```

---

## 1. 45-Tag Kernel Subsystem Manifest (`0x1402fe990`)

Every subsystem is tagged by a 4-byte ASCII identifier in `.rdata` at `0x1402fe990` (moved from `0x2CE200` in earlier builds; `IZ` tag removed, leaving 45 tags):

| Group | Tags | Subsystem Role |
| :--- | :--- | :--- |
| **WFP Network** | `ClfC`, `ClfI`, `ClfO`, `Clfs`, `WfpC`, `WfpS` | Windows Filtering Platform callout & classify (`In`/`Out`/`Stream`) |
| **Registry** | `CM11`, `CM13`, `CM16`, `CM17`, `CM20`, `CM25`, `CM26`, `CM27`, `CM28`, `CM29`, `CM31`, `CM32`, `CMAl`, `CMCa`, `CMSb`, `CMSc` | `CmRegisterCallbackEx` OS-build-specific handlers & operation families |
| **Notify** | `Ntf0`, `NtFB`, `NtFf`, `NtFL` | Process (`NtFB`), Thread (`NtFf`), and Image-Load (`NtFL`) notify routines |
| **Handles** | `Obtb` | `ObRegisterCallbacks` (`PsProcessType` & `PsThreadType`, altitude `327530`) |
| **Device / DMA** | `Devi`, `UsbC` | PnP / PCIe device tree & USB/HID class auditing |
| **Memory / VM** | `ViMm`, `SmBf`, `SmMm`, `SmMs` | Virtual memory / VAD introspection & SMBIOS fingerprinting |
| **ETW / Integrity** | `EtwB`, `Wdog`, `PcSi`, `Plcl`, `ScCB` | ETW-TI subscriber, watchdog self-check, signature/policy classifiers |
| **Platform / Misc** | `Cont`, `Dcdd`, `UdMI`, `Uref`, `WDIs`, `Nhfs`, `Uswd` | Container/message lib, WDI, NTFS/FS helpers, usermode-driver checks |

---

## 2. Process, Thread & Image-Load Callbacks

### 2.1 Process Callback (`PsSetCreateProcessNotifyRoutineEx2` — `NtFB`)
- **ABI:** `(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo)`
- **Create (`CreateInfo != NULL`):** Classifies image path hash; tracks protected game PIDs; can veto known-bad loaders pre-creation (`CreationStatus = STATUS_ACCESS_DENIED`).
- **Exit (`CreateInfo == NULL`):** Resolves internal process record, updates atomic state, and when the tracked game record exits with non-zero status, records **8 structured crash values** (`ErrRpt_GameCrash*`).

### 2.2 Thread Callback (`PsSetCreateThreadNotifyRoutine` — `NtFf`)
- **ABI:** `(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create)`
- Filters to protected processes, performs lock-free reference publication via `lock cmpxchg [record+0x4e8], replacement`, and reads `ETHREAD.StartAddress` (build-indexed offset):
  - **Game / EAC module / `ntdll!LdrpInitializeThunk`:** Permitted.
  - **Non-whitelisted LDR module:** Flagged.
  - **Unbacked VAD region (not in `PEB->Ldr`):** High-severity manual-map / shellcode flag.

### 2.3 Image-Load Callback (`PsSetLoadImageNotifyRoutine` — `NtFL`)
- **ABI:** `(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo)`
- Checks `ImageInfo->Properties & 0x400` to read extended `FileObject` at `ImageInfo + 0x28`.
- Extracts final UTF-16 path component (rejecting NUL, `:`, `\`, empty/trailing components).
- Compares process section base against `ImageInfo->ImageBase` for main-image detection.
- Excludes `\System32\Drivers\` and 5 graphics DLLs for system-image fast-path; classifies `.ocx`, `.sys`, `.dll` (`0x14030912d`) and anchors `\SystemRoot\System32\ntoskrnl.exe` (`0x140309151`), `securekernel.exe` (`0x140309173`), `hvix64.exe` (`0x140309199`), and `hvax64.exe` (`0x1403091b9`).

---

## 3. Handle Stripping (`ObRegisterCallbacks` — `Obtb`)

Registered at altitude **`327530`** for `PsProcessType` and `PsThreadType` on `OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE`:
- **Skips:** `KernelHandle == TRUE`, `opener == targetPid` (self), and Authenticode-verified trusted openers.
- **Process Strip Mask:** Strips `PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE | PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE`.
- **Thread Strip Mask:** Strips `THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_TERMINATE | THREAD_DIRECT_IMPERSONATION | THREAD_SET_INFORMATION | THREAD_SET_THREAD_TOKEN`.
- **Post-Callback & Audit:** Updates `DesiredAccess` in place and logs opener PID + context into session telemetry (the strip itself is both prevention and a detection signal).

---

## 4. Registry Callback (`CmRegisterCallbackEx` — Altitude `327530`)

The dispatcher handles three raw classes (`RegNtPreSetValueKey`, `RegNtPreQueryValueKey`, `RegNtPreOpenKeyEx`), comparing UTF-16 strings via `0xFFDF` ASCII-case masking and `ObQueryNameString` (`0x400`-byte `OBJECT_NAME_INFORMATION`).

### 4.1 `RegNtPreSetValueKey` — Persistence Block & Firewall Bypass
- **Blocked with `STATUS_ACCESS_DENIED` (25 exact object-name substrings, native + `WOW6432Node`):**
  - `CurrentVersion\Run`, `CurrentVersion\RunOnce`, `SafeBoot`, `Active Setup\Installed Components`, Task Scheduler state, `Services`, `Font Drivers`, `KnownDLLs`, `Credential Providers`
  - `ContextMenuHandlers`, `DragDropHandlers`, `ShellIconOverlayIdentifiers`, `Browser Helper Objects`, `htmlfile\shell\open\command`
  - Winsock `Protocol_Catalog9` and `NameSpace_Catalog5` (32-bit & 64-bit)
- **Firewall Block-Rule Bypass (`STATUS_CALLBACK_BYPASS`):**
  - Matches `Type == REG_SZ`, first char `'v'`/`'V'`, braced-GUID value name, `Action=Block`, `Active=TRUE` under the exact Windows Firewall rules key; silently succeeds without writing the block rule.

### 4.2 `RegNtPreQueryValueKey` — Key Hiding & `RequireSignedAppInit_DLLs` Synthesis
- **Hidden (`STATUS_OBJECT_NAME_NOT_FOUND`, no output written):**
  - Keys: `AppCompatFlags`, `Safer\CodeIdentifiers`, `Session Manager\AppCompatibility`, `Windows\AppCompat`, `AeDebug`, `Image File Execution Options`
  - Values: `SafeDllSearchMode`, `AppInit_DLLs`, `AutodialDLL` (Winsock parameters)
- **Synthesized `RequireSignedAppInit_DLLs` (`KeyValuePartialInformation`):**

| Caller Buffer Length | Returned Status | Buffer Output |
| :--- | :--- | :--- |
| `0..15` bytes | `STATUS_SUCCESS` | None |
| `16..19` bytes | `STATUS_BUFFER_TOO_SMALL` | `Type = REG_DWORD`, `DataLength = 0`, `ResultLength = 20` |
| `20..32` bytes | `STATUS_CALLBACK_BYPASS` | `Type = REG_DWORD`, `DataLength = 4`, **`Value = 1`**, `ResultLength = 20` |

### 4.3 `RegNtPreOpenKeyEx` — Thread-Gated Policy
- Kernel-mode callers pass. User-mode callers branch on `CurrentThreadId == Context.TrackedThreadId`:
  - **Other threads:** Hide `AppCompatibility`, `AppCompat`, `AeDebug`, `Image File Execution Options`, `Wintrust` (`STATUS_OBJECT_NAME_NOT_FOUND`).
  - **Equal thread:** Hide `Safer\CodeIdentifiers`.

---

## 5. Minifilter (`FltRegisterFilter`)

No post-operation callbacks or stream/file/instance contexts are registered; all enforcement is in **pre-operation** callbacks:
- **`IRP_MJ_CREATE`:** Acquires normalized name information, checks `DesiredAccess` + internal policy records, and frees name buffers on exit.
- **`IRP_MJ_SET_INFORMATION`:** Intercepts `FileRenameInformation` (`10`), `FileLinkInformation` (`11`), `FileRenameInformationEx` (`65`), and `FileLinkInformationEx` (`72`) to enforce source/destination path policy.
- **`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`:** At `PASSIVE_LEVEL` on executable section creation, queries `FileStandardInformation`, caps read at `8 MiB`, reads from offset `0`, runs internal PE/payload classifier, and denies disallowed executables with `STATUS_ACCESS_DENIED`.

---

## 6. ETW-TI (`EtwB`), VAD Walker & Bugcheck Callbacks

- **ETW-TI (`{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`):** Kernel-mode `EtwRegister` (does not require PPL) receives `ntoskrnl` telemetry with source/target PID, parameters, and call stack for: `NtAllocateVirtualMemory` (exec), `NtProtectVirtualMemory`, `NtMapViewOfSection` (exec), `NtReadVirtualMemory`, `NtWriteVirtualMemory`, `NtSetContextThread`, `NtQueueApcThread`, `NtCreateThreadEx`.
- **VAD Tree Walker:** Acquires `EPROCESS.AddressCreationLock`, traverses `VadRoot` AVL tree (build-indexed offset), extracts `StartingVpn..EndingVpn`, protection, type (`Private`/`Mapped`/`Image`), and `VadImageMap` file paths to detect unbacked executable memory missing from `PEB->Ldr`.
- **Bugcheck Reason Callbacks:** Two `KeRegisterBugCheckReasonCallback` handlers: Reason 1 updates atomic state; Reason 2 computes paging self-map bases, checks present/large-page PTEs, reloads `CR3`, and walks candidate 4 KiB pages for secondary crash-dump telemetry.

---

## 7. Cryptographic Key Inventory (`.rdata`)

- **12 RSA SubjectPublicKeyInfo blobs** (`06 09 2A 86 48 86 F7 0D 01 01 01`): `0x14260f9b8`, `0x1426100d7`, `0x14261082a`, `0x142610c1f`, `0x14261130f`, `0x1426119c3`, `0x142611fa4`, `0x1426123d2`, `0x142612a4d`, `0x1426131d5`, `0x142613636`, `0x142613d17`.
- **2 `ECS1` ECDSA-P256 public keys:** `0x1402eaff0` and `0x1402fec70`, plus 1 `secp256r1` OID (`0x1402d059e`).
- **0 Ed25519 OIDs:** Driver `SELF_CHECK` and `pbrules.bin` verification use RSA / ECDSA-P256, not Ed25519.
