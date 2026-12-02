# Fortnite Easy Anti-Cheat (EAC-EOS) Sample Index

This directory contains all Fortnite-specific **Easy Anti-Cheat (Epic Online Services)** binaries, configuration files, certificates, cached runtime modules, and logs collected from this system for reverse engineering and emulation analysis.

**Target Metadata (from `Settings.json` & `anticheatlauncher.log`):**
- **Title:** Fortnite (`FortniteClient-Win64-Shipping.exe`)
- **Product ID:** `prod-fn`
- **Sandbox ID:** `fn`
- **Deployment ID:** `62a9473a2dca46b29ccf17577fcf42d7`
- **Module CDN:** `https://modules-cdn.eac-prod.on.epicgames.com/modules/prod-fn/62a9473a2dca46b29ccf17577fcf42d7/win64`
- **Bootstrapper Version:** `2.0.0` (x86-64)

---

## Directory Layout

```text
T:\EAC Reversal\
├── index.md
├── 01_Service_and_Driver\
├── 02_Game_Launchers_and_SDK\
├── 03_Game_EasyAntiCheat_Folder\
│   ├── Certificates\
│   ├── Licenses\
│   └── Localization\
└── 04_Cached_Runtime_Module_prod-fn\
```

---

## 1. `01_Service_and_Driver\`
**Original Paths:** `C:\Program Files (x86)\EasyAntiCheat_EOS\` & `%APPDATA%\EasyAntiCheat\service.log`

System-wide Windows service (`HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS`) and kernel driver responsible for bootstrapper coordination, driver-level integrity/telemetry, and IPC (`\Device\EasyAntiCheat_EOS`).

| File | Size (bytes) | SHA-256 (prefix) | Role |
| :--- | ---: | :--- | :--- |
| `EasyAntiCheat_EOS.exe` | 1,041,336 | `0BBE6D48F45FC155` | Usermode EAC-EOS service executable. Manages driver lifecycle, IPC pipes/events, and module loading. |
| `EasyAntiCheat_EOS.exe.bak` | 1,039,800 | `B289B022C438CBF6` | Previous/backup revision of `EasyAntiCheat_EOS.exe` left by the EAC updater (useful for diffing). |
| `EasyAntiCheat_EOS.sys` | 39,930,520 | `70B07D9FB1E9D8A1` | Kernel-mode anti-cheat driver. Handles process/handle callbacks, VAD/memory checks, driver inventory, and challenge-response telemetry. |
| `service.log` | 5,918 | `952C457B516D8078` | Setup/service install & verify log (`EAC Setup`), showing `install prod-fn` and `verify-and-install` actions. |

---

## 2. `02_Game_Launchers_and_SDK\`
**Original Path:** `A:\Fortnite\Fortnite\FortniteGame\Binaries\Win64\`

Game-side bootstrapper stubs, launchers, and the Epic Online Services SDK DLL that bridges Fortnite to `EasyAntiCheat_EOS`.

| File | Size (bytes) | SHA-256 (prefix) | Role |
| :--- | ---: | :--- | :--- |
| `FortniteClient-Win64-Shipping_EAC_EOS.exe` | 5,210,040 | `70AB63C198397E46` | EAC-EOS protected launcher/stub executable. Initializes the EAC bootstrapper (`2.0.0`), downloads/loads `easyanticheat_x64.eac`, and spawns `FortniteClient-Win64-Shipping.exe`. |
| `FortniteBootstrapper.exe` | 3,155,896 | `D07244B6E6862949` | Pre-launch bootstrapper invoked by Epic Games Launcher; reads `FortniteBootstrapper.ini`. |
| `FortniteBootstrapper.ini` | 116 | `6E47687856967354` | Plaintext config (`ApplicationPath=./FortniteLauncher.exe`, `ClientDirectory=../../../`, `WaitForExit=1`, `NoOperation=0`). |
| `FortniteLauncher.exe` | 8,213,432 | `B45E6DE26E12C00F` | Secondary launcher binary that hands off execution to the EAC-protected client executable. |
| `EOSSDK-Win64-Shipping.dll` | 47,839,632 | `9C9C7EF7E6CF0006` | Epic Online Services SDK. Exports `EOS_AntiCheatClient_*` (`BeginSession`, `EndSession`, `ReceiveMessageFromServer`, `AddNotifyMessageToServer`, etc.) used by the game client. |

> **Note:** `FortniteClient-Win64-Shipping.exe` (~508 MB) was left in place at `A:\Fortnite\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe` rather than duplicated.

---

## 3. `03_Game_EasyAntiCheat_Folder\`
**Original Path:** `A:\Fortnite\Fortnite\FortniteGame\Binaries\Win64\EasyAntiCheat\`

Per-title configuration, setup helper, embedded certificates, splash UI, and localization bundled with Fortnite.

| File / Subfolder | Size (bytes) | SHA-256 (prefix) | Role |
| :--- | ---: | :--- | :--- |
| `EasyAntiCheat_EOS_Setup.exe` | 985,896 | `B8F03456397D455A` | Installer/repair utility for the `EasyAntiCheat_EOS` service. |
| `Settings.json` | 352 | `F14B14F41880553C` | Active title config (`productid: prod-fn`, `sandboxid: fn`, `deploymentid: 62a9473a2dca46b29ccf17577fcf42d7`, `allow_null_client: false`). |
| `DefaultSettings.json` | 453 | `0AED03ECF15955E2` | Default fallback copy of `Settings.json`. |
| `SplashScreen.png` | 624,669 | `CFF726438EE986B6` | Splash graphic displayed by the bootstrapper during initialization. |
| `Certificates\base.bin` | 62,825 | `C61662AB602C0EFE` | Binary certificate/trust blob used to verify EAC module signatures. |
| `Certificates\base.cer` | 1,140 | `B67DB25DA454D789` | X.509 certificate for EAC verification. |
| `Certificates\runtime.conf` | 1,108 | `23355CBED29A1B5F` | Encrypted/encoded runtime configuration blob. |
| `Licenses\*` | — | — | Third-party license texts (`Apache-2.0.txt`, `Licenses.txt`, `MIT.txt`). |
| `Localization\*.cfg` | — | — | 17 localization string tables (`cs_cz.cfg` through `zh_tw.cfg`) for bootstrapper/error UI messages. |

---

## 4. `04_Cached_Runtime_Module_prod-fn\`
**Original Path:** `%APPDATA%\EasyAntiCheat\prod-fn\62a9473a2dca46b29ccf17577fcf42d7\`

The dynamic usermode anti-cheat payload fetched from Epic's CDN at game launch (`prod-fn` / `62a9473a2dca46b29ccf17577fcf42d7`).

| File | Size (bytes) | SHA-256 (prefix) | Role |
| :--- | ---: | :--- | :--- |
| `easyanticheat_x64.eac` | 32,524,216 | `127DBD7FFCBE0EB3` | Protected/packed x64 EAC client runtime module downloaded from `modules-cdn.eac-prod.on.epicgames.com`. Loaded in-process to run usermode checks and generate challenge-response packets. |
| `easyanticheat_x64.eac.metadata` | 88 | `D0C07AAFF5FB816C` | Version/hash metadata for the cached `.eac` module. |
| `settings.bin` | 316 | `E35CFD811AFE3C06` | Binary-serialized EAC deployment/cache settings. |
| `anticheatlauncher.log` | 3,019 | `EAED0B73CBC8B57B` | Bootstrapper execution log showing `Settings.json` load, CDN fetch (`200 OK`, `32524216 bytes`), and `Launcher finished with: 301, 'Easy Anti-Cheat successfully loaded in-game'`. |

---

## Execution & Data Flow Summary

```text
FortniteBootstrapper.exe (reads FortniteBootstrapper.ini)
  └─> FortniteLauncher.exe
        └─> FortniteClient-Win64-Shipping_EAC_EOS.exe
              ├─ Reads Settings.json + Certificates/ + Localization/
              ├─ Connects to EasyAntiCheat_EOS.exe / EasyAntiCheat_EOS.sys
              ├─ Fetches/verifies easyanticheat_x64.eac (prod-fn)
              └─ Launches FortniteClient-Win64-Shipping.exe
                    └─ Loads EOSSDK-Win64-Shipping.dll (EOS_AntiCheatClient_*)
                          └─ Exchanges challenge/heartbeat payloads with server
```
