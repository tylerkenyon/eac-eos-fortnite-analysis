# Easy Anti-Cheat (EOS / Fortnite `prod-fn`) — Reverse Engineering & Architecture Analysis

### Many thanks to Gemini 4 Hydrogen!


> **Comprehensive technical teardown** of Fortnite's **Easy Anti-Cheat (Epic Online Services Edition)** stack — covering the usermode service, chain-ciphered runtime module (`easyanticheat_x64.eac`), EOS SDK C-ABI, `r12`-caged kernel driver (`EasyAntiCheat_EOS.sys` v3.2.0), ring-0 callbacks, hardware/DMA/HWID telemetry, and the **complete detection catalog & execution flows**.

---

## Architecture at a Glance

```mermaid
flowchart TB
    subgraph Disk["Disk & Config Artifacts"]
        CFG["Settings.json + base.cer + base.bin + runtime.conf"]
        CACHE["easyanticheat_x64.eac (Chain-Cipher) + settings.bin + .metadata"]
    end

    subgraph Usermode["Usermode Stack"]
        LAUNCH["FortniteLauncher.exe -> FortniteClient-Win64-Shipping_EAC_EOS.exe"]
        SDK["EOSSDK-Win64-Shipping.dll (57 EOS_AntiCheat* Exports)"]
        MOD["easyanticheat_x64.unpacked.dll (Exports a,b,c,d,e + Embedded TLS + 29.3 MiB .data)"]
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

## Documentation Index

| Document | Contents |
| :--- | :--- |
| **[docs/00_Sample_Inventory.md](docs/00_Sample_Inventory.md)** | Complete inventory, SHA-256 hashes, and disk layout of all captured `prod-fn` samples. |
| **[docs/01_Boot_and_IPC_Architecture.md](docs/01_Boot_and_IPC_Architecture.md)** | Boot chain, `EasyAntiCheat_EOS.exe` service & TPM/CRYPT32 imports, `Global\EasyAntiCheat_*` IPC, `.eac` decryption. |
| **[docs/02_Driver_Obfuscation_and_Devirt.md](docs/02_Driver_Obfuscation_and_Devirt.md)** | PE layout (`.text` + Image B + 34.8 MiB Section 7), `0x1c0`-byte `r12` context cage, SplitMix64 CFF, `0x1401bf566` resolver. |
| **[docs/03_Kernel_Callbacks_and_Enforcement.md](docs/03_Kernel_Callbacks_and_Enforcement.md)** | Complete 45-tag manifest (`0x1402fe990`), `Ob`/`Ps`/`Cm`/`Flt` callbacks, `ETW-TI`, `ntoskrnl`/`hvix64` integrity, `ECS1` keys. |
| **[docs/04_DMA_HWID_and_Hardware_Telemetry.md](docs/04_DMA_HWID_and_Hardware_Telemetry.md)** | Instruction-level hardware footprint (`CPUID`, `RDTSC`, `RDMSR`, `INVD`, `DRx`, `VMCALL`), PCIe `MCFG`, IOMMU, `UsbC`, HWID. |
| **[docs/05_Usermode_Agent_EOS_and_Protocol.md](docs/05_Usermode_Agent_EOS_and_Protocol.md)** | All 57 `EOSSDK` Anti-Cheat exports, unpacked `easyanticheat_x64.unpacked.dll` internals, embedded TLS, `SELF_CHECK` & heartbeat. |
| **[docs/06_Complete_Detection_Catalog_and_Flows.md](docs/06_Complete_Detection_Catalog_and_Flows.md)** | **Master catalog of every EAC check, detection, telemetry tag (`0x10xx..0x1Dxx`), `pbrules.bin` rule, and Mermaid execution flow.** |

---

## Key Technical Findings

| Layer | Target / Artifact | Key Findings |
| :--- | :--- | :--- |
| **Usermode Payload** | `easyanticheat_x64.eac` (`32,524,216` B) | Encrypted with a reverse-pass byte-chaining cipher (`DecryptPayload`); decrypts directly to a valid x64 PE (`easyanticheat_x64.unpacked.dll`, exports `a`–`e`, embedded TLS cipher suites, 29.3 MiB high-entropy `.data`). |
| **Kernel Driver** | `EasyAntiCheat_EOS.sys` v3.2.0 (`39,930,520` B) | **Not** VMProtect/Themida packed (`Core.pdb`, Clang/LLD). Uses a custom **`r12` context cage** (`0x1c0`-byte frame via `save_ctx` @ `0x140379005` / `restore_ctx` @ `0x14037912d`), **11,772** cage entry bridges, **11,291** VM→native gates, and **1,174** SplitMix64 (`0xbf58476d1ce4e5b9`) constants. |
| **Import Hiding** | IAT & `0x1401bf566` | IAT contains **only 1 dummy import** (`FLTMGR.SYS!FltRegisterFilter`, 0 xrefs). All kernel APIs resolve at runtime via `0x1401bf566` + per-callsite 64-bit `mul`/`xor` unmasking. |
| **Ring-0 Integrity** | `DriverEntry` (`0x14026aeb8`) | Runs a ~1.03M-block `.text` self-integrity hash loop (`0x14092c398..0x14092e6ba`), embeds two `ECS1` ECDSA-P256 public keys (`0x1402eaff0`, `0x1402fec70`), and verifies `\SystemRoot\System32\ntoskrnl.exe`, `hvix64.exe`, and `hvax64.exe`. |
| **DMA & Hardware** | PCIe / IOMMU / USB / TPM | **Zero** legacy `0xCF8/0xCFC` I/O port scans; uses `HalGetBusDataByOffset`, `Pci.sys` IRPs, and ACPI `MCFG`/`DMAR`/`IVRS`. Audits USB/HID (`UsbC`), `DRx` (1,259 hits), `CPUID`/`RDTSC`/`RDMSR`/`INVD`, and TPM Platform Quotes (`tbs.dll`). |
| **EOS SDK ABI** | `EOSSDK-Win64-Shipping.dll` | Exports **57** `EOS_AntiCheat*` functions (ordinals `27..81`, `634..635`) bridging game sessions, peer auth, and `SELF_CHECK` heartbeats. |

---

## Repository Structure

```text
.
├── README.md                                  # Repository overview & quickstart
├── docs/                                      # Structured technical chapters
│   ├── README.md                              # Docs master index & architecture
│   ├── 00_Sample_Inventory.md                 # Target sample hashes & disk layout
│   ├── 01_Boot_and_IPC_Architecture.md        # Boot flow, Service, TPM, IPC & .eac unpacking
│   ├── 02_Driver_Obfuscation_and_Devirt.md    # PE split, r12 context cage, SplitMix64 & devirt
│   ├── 03_Kernel_Callbacks_and_Enforcement.md # 45-tag manifest, Ob/Ps/Cm/Flt/ETW-TI, ECDSA
│   ├── 04_DMA_HWID_and_Hardware_Telemetry.md  # PCIe MCFG, IOMMU, UsbC/kmbox, Hypervisor, HWID
│   ├── 05_Usermode_Agent_EOS_and_Protocol.md  # EOSSDK 57 exports, unpacked DLL & heartbeat
│   └── 06_Complete_Detection_Catalog_and_Flows.md # Exhaustive detection catalog & flowcharts
├── scripts/                                   # Organized Python analysis tooling
│   ├── unpacking/                             # .eac decryptor & usermode DLL inspectors
│   ├── static/                                # PE/table/resolver/devirtualization scanners
│   ├── emulation/                             # Unicorn Engine DriverEntry & export tracers
│   └── output/                                # Extracted string dumps (unpacked_dll_strings.txt)
└── samples/                                   # Configs, certs, logs & metadata (binaries gitignored)
    ├── 01_Service_and_Driver/
    ├── 02_Game_Launchers_and_SDK/
    ├── 03_Game_EasyAntiCheat_Folder/
    ├── 04_Cached_Runtime_Module_prod-fn/
    └── Unpacked_EAC/
```

---

## Reproducing the Analysis

### Prerequisites
```bash
pip install pefile capstone unicorn
```

### Run Scripts
Place your local Fortnite / EAC-EOS binaries into `samples/` (see [docs/00_Sample_Inventory.md](docs/00_Sample_Inventory.md)), then run:

```bash
# 1. Decrypt easyanticheat_x64.eac -> samples/Unpacked_EAC/easyanticheat_x64.unpacked.dll
python scripts/unpacking/unpack_eac.py

# 2. Inspect unpacked usermode DLL & EOSSDK exports
python scripts/unpacking/inspect_unpacked_eac.py
python scripts/unpacking/deep_inspect_usermode.py

# 3. Analyze EasyAntiCheat_EOS.sys structure, tables, & Unicorn DriverEntry trace
python scripts/static/analyze_driver.py
python scripts/static/extract_tables.py
python scripts/static/devirt_lift.py
python scripts/emulation/fast_trace.py
```

---

## Disclaimer

This repository is strictly for **security research, reverse engineering, and educational analysis** of anti-cheat architecture and kernel protection mechanisms. No proprietary binaries are redistributed in this repository.
