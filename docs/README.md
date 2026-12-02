# Easy Anti-Cheat (EOS / Fortnite `prod-fn`) — Master Technical Index

> **Target Build:** Fortnite `prod-fn` (`deploymentid: 62a9473a2dca46b29ccf17577fcf42d7`) | **Driver:** `EasyAntiCheat_EOS.sys` v3.2.0 (`2026-11-11 08:25:16 UTC`, `39,930,520` B) | **Usermode Module:** `easyanticheat_x64.eac` (`2026-11-11 09:13:53 UTC`, `32,524,216` B).

---

## 1. Documentation Chapters

| Chapter | Focus |
| :--- | :--- |
| [00_Sample_Inventory.md](00_Sample_Inventory.md) | Captured binaries, SHA-256 digests, original system paths, and metadata. |
| [01_Boot_and_IPC_Architecture.md](01_Boot_and_IPC_Architecture.md) | Boot sequence, `EasyAntiCheat_EOS.exe` service, TPM/`CRYPT32`, named IPC, `.eac` decryption. |
| [02_Driver_Obfuscation_and_Devirt.md](02_Driver_Obfuscation_and_Devirt.md) | Dual-image PE split, `0x1c0`-byte `r12` context cage, SplitMix64 CFF, `0x1401bf566` resolver. |
| [03_Kernel_Callbacks_and_Enforcement.md](03_Kernel_Callbacks_and_Enforcement.md) | 45-tag manifest (`0x1402fe990`), `Ob`/`Ps`/`Cm`/`Flt`/`ETW-TI` callbacks, `ECS1` ECDSA-P256 keys. |
| [04_DMA_HWID_and_Hardware_Telemetry.md](04_DMA_HWID_and_Hardware_Telemetry.md) | Hardware instructions, PCIe `MCFG` & Bus Master checks, IOMMU/VT-d, `UsbC`/`kmbox`, HWID. |
| [05_Usermode_Agent_EOS_and_Protocol.md](05_Usermode_Agent_EOS_and_Protocol.md) | 57 `EOSSDK` Anti-Cheat exports, unpacked DLL emulation (`a..e`), TLS stack, `SELF_CHECK`. |
| [06_Complete_Detection_Catalog_and_Flows.md](06_Complete_Detection_Catalog_and_Flows.md) | Exhaustive reference of **every check, detection, tag (`0x10xx..0x1Dxx`), and Mermaid flow**. |

---

## 2. Script Directory Layout (`../scripts/`)

- **`../scripts/unpacking/`** — `unpack_eac.py`, `inspect_unpacked_eac.py`, `deep_inspect_usermode.py`
- **`../scripts/static/`** — `analyze_driver.py`, `extract_tables.py`, `resolve_apis.py`, `devirt_lift.py`, `deep_driver_and_sdk.py`, `extract_ipc_strings.py`, `devirt_sys_full.py`, `devirt_eac_dll_real.py`, etc.
- **`../scripts/emulation/`** — `fast_trace.py`, `devirt_trace.py`, `trace_eac_exports.py`, `trace_eac_driver_full.py`, `probe_*.py`
- **`../scripts/output/`** — `unpacked_dll_strings.txt` (all `659` `.rdata` strings from `easyanticheat_x64.unpacked.dll`)
