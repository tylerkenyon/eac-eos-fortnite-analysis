# Easy Anti-Cheat (EOS / Fortnite `prod-fn`) — Master Technical Overview

> **Target Build:** Fortnite `prod-fn` (`deploymentid: 62a9473a2dca46b29ccf17577fcf42d7`) | **Driver:** `EasyAntiCheat_EOS.sys` v3.2.0 (`2026-11-11 08:25:16 UTC`, `39,930,520` B) | **Usermode Module:** `easyanticheat_x64.eac` (`2026-11-11 09:13:53 UTC`, `32,524,216` B).

---

## 1. Master End-to-End Architecture

```mermaid
flowchart TB
    subgraph Disk["Disk Artifacts (T:\EAC Reversal\)"]
        CFG["Settings.json + base.cer + base.bin + runtime.conf"]
        CACHE["easyanticheat_x64.eac (Chain-Cipher) + settings.bin + .metadata"]
    end

    subgraph Usermode["Usermode Processes"]
        LAUNCH["FortniteLauncher.exe -> FortniteClient-Win64-Shipping_EAC_EOS.exe"]
        SDK["EOSSDK-Win64-Shipping.dll (57 EOS_AntiCheat* Exports)"]
        MOD["easyanticheat_x64.unpacked.dll (Exports a,b,c,d,e + TLS + 29.3 MiB .data)"]
        SVC["EasyAntiCheat_EOS.exe (Service: tbs.dll TPM + CRYPT32 + ADVAPI32)"]
    end

    subgraph IPC["Kernel-Usermode IPC"]
        SHM["Global\\EasyAntiCheat_EOSBin (Shared Memory)"]
        EVT["EOSEventDriver / EOSEventGame / EOSEventModule"]
    end

    subgraph Kernel["Ring-0: EasyAntiCheat_EOS.sys (39.9 MB)"]
        CAGE["r12 Context Cage (0x1c0 Frame, 11,772 Bridges, 11,291 Gates)"]
        RESOLVER["SplitMix64 Dynamic API Resolver (0x1401bf566)"]
        SELF["DriverEntry Self-Hash (0x14092c398) + ECDSA-P256 Keys"]
        MON["45-Tag Subsystems: Obtb, CM*, Flt, ViMm, UsbC, Devi, WfpC/S, EtwB"]
    end

    subgraph Cloud["Epic Online Services"]
        EOS["EOS Anti-Cheat Server & Telemetry (api.epicgames.dev)"]
    end

    CFG --> SVC
    CACHE -->|"DecryptPayload()"| MOD
    LAUNCH --> SDK --> MOD
    SVC -->|"StartService / LoadDriver"| Kernel
    SVC <-->|"TPM Quote + Cert Check"| MOD
    MOD <--> SHM & EVT <--> Kernel
    CAGE --> RESOLVER
    CAGE --> MON
    SELF --> SHM
    SDK <-->|"Encrypted Heartbeats"| EOS
    SVC -->|"sdkevents / eteventstream"| EOS
```

---

## 2. Documentation Index

| Document | Contents |
| :--- | :--- |
| [01_Boot_and_IPC_Architecture.md](file:///T:/EAC%20Reversal/Analysis/01_Boot_and_IPC_Architecture.md) | Boot chain, `EasyAntiCheat_EOS.exe` service & TPM/CRYPT32 imports, `Global\EasyAntiCheat_*` IPC objects, `easyanticheat_x64.eac` chain-cipher decryption, `base.cer`/`base.bin`/`settings.bin` formats. |
| [02_Driver_Obfuscation_and_Devirt.md](file:///T:/EAC%20Reversal/Analysis/02_Driver_Obfuscation_and_Devirt.md) | PE layout (`.text` + Image B + 34.8 MiB Section 7), exact `0x1c0`-byte `r12` context frame (`save_ctx`/`restore_ctx`), SplitMix64 CFF, `0x1401bf566` API resolver, and devirtualization pipeline. |
| [03_Kernel_Callbacks_and_Enforcement.md](file:///T:/EAC%20Reversal/Analysis/03_Kernel_Callbacks_and_Enforcement.md) | Complete 45-tag manifest (`0x1402fe990`), `ObRegisterCallbacks` handle stripping, `Ps*` thread/image notifies, `ntoskrnl.exe`/`hvix64.exe`/`hvax64.exe` integrity checks, and `ECS1` ECDSA-P256 keys. |
| [04_DMA_HWID_and_Hardware_Telemetry.md](file:///T:/EAC%20Reversal/Analysis/04_DMA_HWID_and_Hardware_Telemetry.md) | Instruction-level hardware footprint (`CPUID`, `RDTSC`, `RDMSR`, `INVD`, `DRx`, `VMCALL`), PCIe `MCFG` config-space & Bus Master checks, IOMMU/VT-d/AMD-Vi, `UsbC`/`kmbox`, and TPM/SMBIOS/NVMe HWID. |
| [05_Usermode_Agent_EOS_and_Protocol.md](file:///T:/EAC%20Reversal/Analysis/05_Usermode_Agent_EOS_and_Protocol.md) | All 57 `EOSSDK` Anti-Cheat exports, unpacked `easyanticheat_x64.unpacked.dll` internals, embedded TLS stack, `SELF_CHECK` & server challenge-response heartbeat, and emulation requirements. |
| [driver_analysis.md](file:///T:/EAC%20Reversal/Analysis/driver_analysis.md) | Initial raw Unicorn trace & structural metrics log. |

---

## 3. Analysis Scripts & Unpacked Artifacts in `T:\EAC Reversal\Analysis\`

- **Unpacked Payload:** [easyanticheat_x64.unpacked.dll](file:///T:/EAC%20Reversal/Analysis/Unpacked_EAC/easyanticheat_x64.unpacked.dll) (`32,524,216` B, valid x64 PE DLL)
- **Scripts:**
  - [unpack_eac.py](file:///T:/EAC%20Reversal/Analysis/unpack_eac.py) — Decrypts `easyanticheat_x64.eac`, diffs `EasyAntiCheat_EOS.exe` vs `.bak`, inspects `.cer`/`.bin`/`.metadata`.
  - [inspect_unpacked_eac.py](file:///T:/EAC%20Reversal/Analysis/inspect_unpacked_eac.py) & [deep_inspect_usermode.py](file:///T:/EAC%20Reversal/Analysis/deep_inspect_usermode.py) — Inspects `easyanticheat_x64.unpacked.dll` exports (`a..e`), cage bridges, service & `EOSSDK` strings.
  - [analyze_driver.py](file:///T:/EAC%20Reversal/Analysis/analyze_driver.py), [fast_trace.py](file:///T:/EAC%20Reversal/Analysis/fast_trace.py), [extract_tables.py](file:///T:/EAC%20Reversal/Analysis/extract_tables.py), [resolve_apis.py](file:///T:/EAC%20Reversal/Analysis/resolve_apis.py), [devirt_lift.py](file:///T:/EAC%20Reversal/Analysis/devirt_lift.py), [deep_driver_and_sdk.py](file:///T:/EAC%20Reversal/Analysis/deep_driver_and_sdk.py) — Static + Unicorn emulation analysis of `EasyAntiCheat_EOS.sys`.
