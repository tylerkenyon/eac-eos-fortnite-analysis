# 01 — Boot, Process Staging, IPC & `easyanticheat_x64.eac` Unpacking

## 1. Boot & Process Staging Architecture

Fortnite's `EAC-EOS` launch is a multi-process pipeline spanning a bootstrapper, launcher, Windows service, protected game process, and kernel driver.

```mermaid
sequenceDiagram
    autonumber
    participant Boot as FortniteBootstrapper.exe
    participant Launch as FortniteLauncher.exe
    participant Wrap as FortniteClient_EAC_EOS.exe
    participant Svc as EasyAntiCheat_EOS.exe (SYSTEM)
    participant Drv as EasyAntiCheat_EOS.sys (Ring-0)
    participant Game as Protected Game Process
    participant EOS as Epic Online Services

    Boot->>Launch: Spawn with Product/Deployment/Sandbox IDs
    Launch->>Wrap: Load easyanticheat_x64.eac -> DecryptPayload()
    Wrap->>Wrap: Call export d() (0x208aa) -> pre-flight checks
    Wrap->>Svc: StartServiceW("EasyAntiCheat_EOSSys")
    Svc->>Svc: Verify base.cer / base.bin + ErrRpt_* state
    Svc->>Svc: Create Global\EasyAntiCheat_EOSBin (96 MiB)
    Svc->>Svc: Create 3 Named Events (Module, Driver, Game)
    Svc->>Drv: CreateServiceW + StartServiceW (extracts .sys)
    Drv->>Drv: Self-hash .text, register callbacks + \Device\EasyAntiCheat_EOS
    Svc->>Wrap: Signal EOSEventDriver & EOSEventModule
    Wrap->>Game: Spawn protected game, signal EOSEventGame
    Game->>Drv: CreateFileW(\\.\EasyAntiCheat_EOS) -> handle 0x12019f
    Game->>EOS: EOSSDK BeginSession -> PollStatus -> Heartbeats
```

---

## 2. Captured Process Roles & Shared Objects

| Component | Binary / Name | Role & Observed Kernel State |
| :--- | :--- | :--- |
| **EAC Service** | `EasyAntiCheat_EOS.exe` (`1,041,336` B, 32-bit) | Creates/owns `Global\EasyAntiCheat_EOSBin` (`96 MiB` pagefile-backed section), owns full-access handles to all 3 readiness events, waits on `EOSEventGame`, holds TPM (`tbs.dll`), CNG (`KsecDD`), `CRYPT32`, `NSI`/`AFD` (`TCP/443`), and EventLog handles. |
| **EAC Wrapper** | `FortniteClient-Win64-Shipping_EAC_EOS.exe` (`5,210,040` B) | Maps second view of `EasyAntiCheat_EOSBin`, holds `SYNCHRONIZE \| EVENT_MODIFY_STATE` handle to `EOSEventGame`, opens `\Device\EasyAntiCheat_EOS` (`0x12019f`). |
| **Protected Game** | `FortniteClient-Win64-Shipping.exe` | Holds own `FILE_OBJECT` to `\Device\EasyAntiCheat_EOS` (`0x12019f`), loads `EOSSDK-Win64-Shipping.dll` (`57` `EOS_AntiCheat*` exports), expands to >150 threads and thousands of handles. |
| **Kernel Driver** | `EasyAntiCheat_EOS.sys` (`39,930,520` B) | Registers `\Driver\EasyAntiCheat_EOSSys`, `\Device\EasyAntiCheat_EOS`, `\GLOBAL??\EasyAntiCheat_EOS`, 7 callback families, and minifilter. |

### 2.1 Shared Staging Section (`Global\EasyAntiCheat_EOSBin`)
- **Backing:** `96 MiB` pagefile-backed section (`_SEGMENT` has `FileObject == NULL`; `u1` identifies the EAC service PID as creator, `u2` identifies the service's `FirstMappedVa`).
- **Envelope Layout:**
  - `+0x18`: `uint32_t rawLength`
  - `+0x1C`: `uint8_t rawDriverPE[rawLength]` — complete `EasyAntiCheat_EOS.sys` image including `IMAGE_DIRECTORY_ENTRY_SECURITY` and primary/nested Authenticode signatures.
- Both the service and wrapper map byte-identical views of this section.

### 2.2 Named Readiness Events
| Event Object | Early Launch Epoch | Steady State |
| :--- | :--- | :--- |
| `Global\EasyAntiCheat_EOSEventModule` | Signaled, 0 waiters | Signaled, 0 waiters |
| `Global\EasyAntiCheat_EOSEventDriver` | Signaled, 0 waiters | Signaled, 0 waiters |
| `Global\EasyAntiCheat_EOSEventGame` | Unsignaled, 1 EAC service waiter | Signaled, 0 waiters |

---

## 3. Device Namespace, ACLs & `IRP_MJ_DEVICE_CONTROL`

### 3.1 Native Objects & Security Descriptors
- **Driver Object:** `\Driver\EasyAntiCheat_EOSSys`
  - `LocalSystem`: `0x001f01ff` (`FULL_CONTROL`)
  - `Built-in Administrators`: `0x001200a9` (`READ_CONTROL | GENERIC_READ | GENERIC_EXECUTE`)
- **Device Object:** `\Device\EasyAntiCheat_EOS`
  - `DeviceType`: `0x22` (`FILE_DEVICE_UNKNOWN`)
  - `Flags`: `0x40` (`DO_DEVICE_HAS_NAME`)
  - `Characteristics`: `0x100` (`FILE_DEVICE_SECURE_OPEN`)
  - `StackSize`: `1`, `DeviceExtension`: `NULL`, `AttachedDevice`: `NULL`
- **Symbolic Link:** `\GLOBAL??\EasyAntiCheat_EOS` -> `\Device\EasyAntiCheat_EOS`
  - `Everyone (WD)` / `All Application Packages (AC)`: `0x00020001` (`SYMBOLIC_LINK_QUERY | READ_CONTROL`)
  - `LocalSystem (SY)` / `Administrators (BA)`: `0x000f0001`

### 3.2 MajorFunction Dispatch Table
- `IRP_MJ_CREATE` (`0x00`) and `IRP_MJ_CLOSE` (`0x02`) share a single 13-node handler that performs **zero** reads from `DEVICE_OBJECT`, `FILE_OBJECT`, `DesiredAccess`, or caller token; it sets `IoStatus.Status = STATUS_SUCCESS`, `IoStatus.Information = 0`, calls `IofCompleteRequest(IRP, IO_NO_INCREMENT)`, and returns `STATUS_SUCCESS`.
- `IRP_MJ_DEVICE_CONTROL` (`0x0E`) enters the protected command dispatcher.
- All other 25 `MajorFunction` slots (including `IRP_MJ_CLEANUP`) point to `nt!IopInvalidDeviceRequest` (`STATUS_INVALID_DEVICE_REQUEST`).

### 3.3 `DEVICE_CONTROL` Command Classes
The dispatcher reads `IRP->CurrentStackLocation` and `Parameters.DeviceIoControl.IoControlCode` (XOR-masked per session with `g_sessionCookie` / `ioctlXorKey` in `a.dll`/`b.dll`), separating **15 `METHOD_NEITHER` control-flow classes** (14 delegated handlers + 1 inline):
- Validates `InputBufferLength` / `OutputBufferLength` with exact boundary checks (`15/16` bytes, `0x237/0x238` bytes, and singleton lengths), `Type3InputBuffer` (null-pointer split), and `IRP->UserBuffer`.
- One class forwards `(InputBufferLength, Type3InputBuffer)` and `(OutputBufferLength, UserBuffer)` directly into an internal state-derived handler.
- Deeper per-call authorization (session token / protected-PID verification) executes inside the delegated handlers or via global state maps rather than in the `CREATE` path.

---

## 4. Service (`EasyAntiCheat_EOS.exe`) Internals

### 4.1 CLI Subcommands (`EasyAntiCheat_EOS_Setup.exe` / Service)
1. `install <productid>` — copies setup to `C:\Program Files (x86)\EasyAntiCheat_EOS` and registers `EasyAntiCheat_EOSSys`.
2. `uninstall <productid>` — removes product registration and `%AppData%\EasyAntiCheat` cache if last game.
3. `repair` — runs `uninstall` + `install` for most recent product.
4. `qa-factory-reset` — wipes all `EasyAntiCheat_EOS` installation and cache directories.
5. `verify-installation <productid>` — exits `0` if installed, non-zero otherwise.
6. `verify-and-install <productid>` — verifies or installs in-place.

### 4.2 Registry Telemetry (`HKLM\Software\EasyAntiCheat_EOS\ErrRpt_*`)
The service maintains **25** crash/init diagnostic values (`UTF-16LE` in `.rdata`):
- **Init State:** `ErrRpt_LastInitTime`, `ErrRpt_LastInitProductId`, `ErrRpt_LastInitSandboxId`, `ErrRpt_LastInitDeploymentId`, `ErrRpt_LastInitBuildId`, `ErrRpt_LastInitInfo1`, `ErrRpt_LastInitInfo2`, `ErrRpt_LastProductId`, `ErrRpt_LastUnloadDuration`, `ErrRpt_ServiceState`, `ErrRpt_GameState`.
- **Crash State:** `ErrRpt_GameCrashPID`, `ErrRpt_GameCrashProductId`, `ErrRpt_GameCrashCreateTime`, `ErrRpt_GameCrashExitTime`, `ErrRpt_GameCrashExitStatus`, `ErrRpt_GameCrashInfo01`, `ErrRpt_GameCrashInfo07..14`.

### 4.3 TPM 2.0 Attestation & EventLog XPath Queries
- **TPM (`tbs.dll` + `TpmCoreProvisioning.dll`):** Calls `Tbsi_Context_Create` / `Tbsip_Submit_Command` / `Tbsi_GetDeviceInfo`, retaining live `TPM2_GetCapability` (`TPM_CAP_HANDLES`, handle `0x810eac00`) and `TPM2_ReadPublic` (`0x810eac00`) command buffers. Queries `SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys`, `PcpTpmPersistentKeyBlob`, `TpmRetrieveEkCertificate`, and `SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation`.
- **Windows EventLog XPath:** Subscribes to system events using the template:
  `Event/System/TimeCreated[timediff(@SystemTime) <= ... and Event/System/Provider[@Name='... and Event/System/Provider[@EventSourceName='... and Event/System/EventID=...`

### 4.4 Telemetry Upload Channels & Event Catalog
The service uploads JSON payloads (`{"Events":[{"EventName":"..."}]}`) via `winhttp.dll` / `libcurl` to two endpoints:
1. `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=sdkevents&AppID=EOSSDK.AntiCheatExt.Service&SessionId=`
2. `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=eteventstream&AppID=easyanticheat&SessionId=`

**24 `AntiCheat.*` Event Names extracted from `.rdata`:**
- `AntiCheat.Error.IntegrityViolation`, `AntiCheat.Error.ServiceUpdateFailed`, `AntiCheat.Error.Bugcheck`, `AntiCheat.Error.BugcheckDetailed`, `AntiCheat.Error.GameTrust`, `AntiCheat.Error.GameApplicationError`, `AntiCheat.Error.GameHardError`, `AntiCheat.Error.Launch`, `AntiCheat.Error.ValidateError`, `AntiCheat.Error.GameException`, `AntiCheat.Error.NetworkProtocol`, `AntiCheat.Error.Theia`, `AntiCheat.Error.Undefined`
- `AntiCheat.Warning.ChunkFailure`, `AntiCheat.Warning.GameTerminationAbnormal`, `AntiCheat.Warning.AbnormalShutdown`, `AntiCheat.Warning.BadOSVersion`
- `AntiCheat.Info.DriverInitResult`, `AntiCheat.Info.DriverInitTime`, `AntiCheat.Info.DriverUnloadDuration`, `AntiCheat.Info.SandboxInfo`, `AntiCheat.Info.SandboxEventInfoFile`, `AntiCheat.Info.SandboxProcess`, `AntiCheat.Generic.TestValue`

---

## 5. `easyanticheat_x64.eac` Chain-Cipher Unpacking

`easyanticheat_x64.eac` (`32,524,216` bytes) is decrypted in-place via a **reverse-pass byte-chaining cipher** (`scripts/unpack_eac.py`):
1. Iterates backwards from `len - 1` down to `1`: `buf[i] = (buf[i] - buf[i - 1]) & 0xFF`.
2. Finalizes byte `0` against a constant seed.
3. Result (`easyanticheat_x64.unpacked.dll`) is a valid x64 PE (`ImageBase = 0x180000000`, exports `a`, `b`, `c`, `d`, `e`, `RSDS` PDB `a.dll`).
