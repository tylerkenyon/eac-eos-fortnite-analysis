# 01. Boot Sequence, Service Architecture, and IPC Pipeline

> **Scope:** End-to-end startup flow of Fortnite + Easy Anti-Cheat (EOS edition), from launcher invocation through service/driver initialization, `easyanticheat_x64.eac` decryption, and shared-memory/event IPC.

---

## 1. Component Inventory & Trust Chain

| Component | Path in `T:\EAC Reversal\` | Arch | Role |
| :--- | :--- | :--- | :--- |
| **Game Bootstrapper** | [FortniteBootstrapper.exe](file:///T:/EAC%20Reversal/02_Game_Launchers_and_SDK/FortniteBootstrapper.exe) | x64 | Initial Epic Launcher / bootstrapper entry; reads [FortniteBootstrapper.ini](file:///T:/EAC%20Reversal/02_Game_Launchers_and_SDK/FortniteBootstrapper.ini). |
| **Protected Launcher** | [FortniteLauncher.exe](file:///T:/EAC%20Reversal/02_Game_Launchers_and_SDK/FortniteLauncher.exe) | x64 | Launches `FortniteClient-Win64-Shipping_EAC_EOS.exe` under EAC protection. |
| **EAC-Protected Game** | [FortniteClient-Win64-Shipping_EAC_EOS.exe](file:///T:/EAC%20Reversal/02_Game_Launchers_and_SDK/FortniteClient-Win64-Shipping_EAC_EOS.exe) | x64 | EAC-wrapped game stub that initializes the EOS Anti-Cheat client. |
| **EOS SDK** | [EOSSDK-Win64-Shipping.dll](file:///T:/EAC%20Reversal/02_Game_Launchers_and_SDK/EOSSDK-Win64-Shipping.dll) | x64 | Exports 57 `EOS_AntiCheat*` C-ABI functions (ordinals `27..81`, `634..635`). |
| **EAC Usermode Service** | [EasyAntiCheat_EOS.exe](file:///T:/EAC%20Reversal/01_Service_and_Driver/EasyAntiCheat_EOS.exe) | x86 | Windows Service (`EasyAntiCheat_EOS`); manages driver lifecycle, TPM attestation, and IPC. |
| **EAC Kernel Driver** | [EasyAntiCheat_EOS.sys](file:///T:/EAC%20Reversal/01_Service_and_Driver/EasyAntiCheat_EOS.sys) | x64 | Ring-0 enforcement driver (`EasyAntiCheat_EOSSys`, v3.2.0, `Core.pdb`). |
| **Encrypted Runtime Module** | [easyanticheat_x64.eac](file:///T:/EAC%20Reversal/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac) | x64 | Chain-cipher-encrypted PE DLL (`32,524,216` B) loaded into the game process. |
| **Game Config & Certs** | [Settings.json](file:///T:/EAC%20Reversal/03_Game_EasyAntiCheat_Folder/Settings.json), [base.cer](file:///T:/EAC%20Reversal/03_Game_EasyAntiCheat_Folder/Certificates/base.cer) | Data | `productid: "prod-fn"`, `sandboxid: "fn"`, X.509 cert (`CN=prod-fn`). |

---

## 2. End-to-End Boot & Handshake Sequence

```mermaid
sequenceDiagram
    autonumber
    participant L as "FortniteLauncher.exe"
    participant G as "Game + EOSSDK-Win64-Shipping.dll"
    participant S as "EasyAntiCheat_EOS.exe (Service)"
    participant K as "EasyAntiCheat_EOS.sys (Ring-0)"
    participant M as "easyanticheat_x64.eac (Unpacked DLL)"
    participant B as "Epic EOS Backend"

    L->>G: "Spawn protected process with Settings.json (prod-fn)"
    G->>S: "StartServiceW('EasyAntiCheat_EOS') via ADVAPI32"
    S->>S: "Validate base.cer & driver code-signing cert (CRYPT32)"
    S->>S: "Collect TPM Platform Quote via tbs.dll (Tbsip_Submit_Command)"
    S->>K: "CreateServiceW / NtLoadDriver ('EasyAntiCheat_EOSSys')"
    K->>K: "DriverEntry (0x14026aeb8): GS cookie, .data init, .text self-hash"
    K->>K: "Register ObRegisterCallbacks, CmRegisterCallback, FltRegisterFilter, Ps* notifies"
    S->>M: "Read cached easyanticheat_x64.eac & decrypt chain cipher"
    G->>M: "Map decrypted PE (exports a, b, c, d, e) into game space"
    S-->>G: "Signal Global\\EasyAntiCheat_EOSEventDriver & EOSEventGame"
    G->>M: "EOS_AntiCheatClient_BeginSession -> initialize telemetry"
    M->>K: "IOCTL / shared section (Global\\EasyAntiCheat_EOSBin)"
    M->>B: "Upload signed heartbeat & sdkevents (api.epicgames.dev)"
```

---

## 3. Service (`EasyAntiCheat_EOS.exe`) Internals

Inspection of [EasyAntiCheat_EOS.exe](file:///T:/EAC%20Reversal/01_Service_and_Driver/EasyAntiCheat_EOS.exe) (1,041,336 B, x86) vs [EasyAntiCheat_EOS.exe.bak](file:///T:/EAC%20Reversal/01_Service_and_Driver/EasyAntiCheat_EOS.exe.bak) (1,039,800 B, delta 1,536 B) confirms both share identical 9-DLL import tables:

- **`ADVAPI32.dll` (39 imports):** `CreateServiceW`, `ChangeServiceConfig2W`, `StartServiceW`, `ControlService`, `ConvertStringSecurityDescriptorToSecurityDescriptorW` (locks down ACLs on shared objects and service handles).
- **`CRYPT32.dll` (15 imports) & `ncrypt.dll` (4 imports):** Validates Authenticode/DigiCert Trusted G4 chains on `EasyAntiCheat_EOS.sys` and parses [base.cer](file:///T:/EAC%20Reversal/03_Game_EasyAntiCheat_Folder/Certificates/base.cer) (`Epic Games -> Online Services -> Anti-Cheat Integrity Intermediate CA -> CN=prod-fn`).
- **`tbs.dll` (5 imports):** `Tbsi_Context_Create`, `Tbsip_Submit_Command`, `Tbsi_GetDeviceInfo` — communicates directly with the TPM Base Services (`SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys`) to sign hardware attestation quotes stored under `SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation`.
- **`WS2_32.dll` (25 imports):** Handles local socket/network transport and telemetry uploads to:
  - `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=sdkevents&AppID=EOSSDK.An...`
  - `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=eteventstream&AppID=easyantich...`

### 3.1 Named Kernel Synchronization & IPC Primitives

From string extraction in [extract_ipc_strings.py](file:///T:/EAC%20Reversal/Analysis/extract_ipc_strings.py), the service, driver, and usermode module coordinate via four global kernel objects:

| Object Name | Type | Purpose |
| :--- | :--- | :--- |
| `Global\EasyAntiCheat_EOSBin` | Section / Shared Memory | Zero-copy ring/command buffer between service, game module, and driver. |
| `Global\EasyAntiCheat_EOSEventDriver` | Named Event | Signaled when `EasyAntiCheat_EOS.sys` completes initialization. |
| `Global\EasyAntiCheat_EOSEventGame` | Named Event | Signaled by the game process / `EOSSDK` session lifecycle. |
| `Global\EasyAntiCheat_EOSEventModule` | Named Event | Signaled when `easyanticheat_x64.eac` is decrypted, mapped, and ready. |

---

## 4. `easyanticheat_x64.eac` Payload Format & Unpacking

The cached runtime module [easyanticheat_x64.eac](file:///T:/EAC%20Reversal/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac) (`32,524,216` B, SHA256 `127dbd7ffcbe0eb35218cd6946bdcf83515cfce21a4e84e4dcd93e3193cac4cf`) is **not** a raw PE on disk (starts with `a7d57e0a0d0f1219...`).

### 4.1 Chain-Cipher Decryption Algorithm

Verified via [unpack_eac.py](file:///T:/EAC%20Reversal/Analysis/unpack_eac.py), the payload uses a reverse-pass byte-chaining cipher (matching `CryptoUtils::DecryptPayload`):

```python
def decrypt_payload(data: bytearray) -> bytearray:
    n = len(data)
    b = bytearray(data)
    b[n - 1] = (b[n - 1] + 3 - 3 * n) & 0xFF
    for i in range(n - 2, 0, -1):
        b[i] = (b[i] + (-3 * i - b[i + 1])) & 0xFF
    b[0] = (b[0] - b[1]) & 0xFF
    return b
```

Applying this transform yields a **directly valid x64 PE DLL** (`MZ` header `4d5a7800...`, no secondary Kraken decompression needed for this build) saved at [easyanticheat_x64.unpacked.dll](file:///T:/EAC%20Reversal/Analysis/Unpacked_EAC/easyanticheat_x64.unpacked.dll) (`TimeDateStamp: 2026-11-11 09:13:53 UTC`, 48 minutes after `EasyAntiCheat_EOS.sys`).

### 4.2 Configuration & Certificate Artifacts

- [base.cer](file:///T:/EAC%20Reversal/03_Game_EasyAntiCheat_Folder/Certificates/base.cer) (`1,140` B): DER-encoded X.509 v3 certificate (`2023-04-17` to `2083-04-17`) binding `prod-fn` to Epic's `Anti-Cheat Integrity Intermediate CA`.
- [base.bin](file:///T:/EAC%20Reversal/03_Game_EasyAntiCheat_Folder/Certificates/base.bin) (`62,825` B): Header `EAC\x00\x05\x00\x00\x00` followed by signed/encrypted game integrity catalog & ruleset.
- [settings.bin](file:///T:/EAC%20Reversal/04_Cached_Runtime_Module_prod-fn/settings.bin) (`316` B): Header `EACS\x01\x00\x00\x00` followed by encrypted persistent client settings (`AntiCheatClientPersistentSettings`).
- [easyanticheat_x64.eac.metadata](file:///T:/EAC%20Reversal/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac.metadata) (`88` B): Plaintext CDN cache validator: `sha1=a7c115fbbcfb765b8a73940f715ea0c6cff34c90`, `etag="dbbe4d6e04cb90e20470d42edf553199"`.

---

## 5. Failure Modes & Pre-Launch Diagnostics

From plaintext strings in [easyanticheat_x64.unpacked.dll](file:///T:/EAC%20Reversal/Analysis/Unpacked_EAC/easyanticheat_x64.unpacked.dll), the service/module enforces strict environment preconditions before allowing the game to enter a match:

| Error Key | Condition Checked |
| :--- | :--- |
| `launcher_error.error_kernel_dse` | Driver Signature Enforcement (DSE) disabled (`g_CiOptions`). |
| `launcher_error.error_kernel_debug` | Kernel debugging enabled (`KdDebuggerEnabled`). |
| `launcher_error.error_kernel_modified` | Patched Windows boot loader / PatchGuard (KPP) disabled. |
| `launcher_error.error_driver_verifier_enabled` | Windows Driver Verifier active on system/EAC. |
| `launcher_error.error_forbidden_driver` / `unrecognized_blacklisted_driver` | Known vulnerable BYOVD driver or unsigned driver loaded. |
| `launcher_error.error_certificate_validation` | DigiCert / Epic X.509 chain failure on `.sys` or `base.cer`. |
