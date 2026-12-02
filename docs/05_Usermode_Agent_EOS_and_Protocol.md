# 05 — Usermode Agent, Launcher Wrapper, `pbrules.bin`, Pipe Protocol & `EOSSDK`

## 1. Two-Stage Usermode Architecture

`EAC-EOS` splits usermode responsibilities across two distinct DLLs:

1. **Launcher Wrapper (`easyanticheat_x64.eac` -> `easyanticheat_x64.unpacked.dll` / `a.dll`, `32,524,216` B):**
   - Decrypted from disk (`ProgramData\Epic\...` or game cache) and loaded by `FortniteLauncher.exe` / `FortniteClient-Win64-Shipping_EAC_EOS.exe`.
   - Exports **5 functions** (`a`, `b`, `c`, `d`, `e`):
     - `a` (`0x1800c56a7`), `b` (`0x1800c5702`), `c` (`0x1800c572e`), `e` (`0x1800c575a`): `r12`-caged state/sync/cleanup handlers (`b` creates 3 `ZwCreateEvent` objects and 6 `RtlInitializeCriticalSection` locks, returning `0x61c8864680b583eb`).
     - `d` (`0x1800208aa`): Native `CPUID` / pre-flight entry point that runs the pre-launch environment checks and starts the game.
   - **Zero `syscall` instructions**; resolves `ntdll.dll` (`0x658e95fa5379efab`) via PEB `InLoadOrderModuleList` (`0x18001ae5a`) and APIs via `0x18001aae3` (5 call sites in `sec6`).
   - Unicorn emulation of `DllMain` (`trace_eac_exports.py`) confirmed it maps a clean copy of `ntdll.dll` from disk (`ZwQueryVirtualMemory` -> `ZwOpenFile` -> `ZwCreateSection` -> `ZwMapViewOfSection` -> `ZwUnmapViewOfSection`) to defeat usermode ntdll hooks before creating its private heap (`RtlCreateHeap` / `RtlAllocateHeap`).

2. **Manual-Mapped Runtime Agent (`C:\Windows\System32\eac_usermode_<Random>.dll`):**
   - Dropped and **manual-mapped** into the protected game process by `EasyAntiCheat_EOS.exe` (no `PEB->Ldr` entry).
   - Driven by **EOS SDK lifecycle exports** rather than `DllMain`: `EOS_AntiCheatClient_BeginSession` initializes integrity checks, connects the named pipe, performs driver `SESSION_AUTH` (deriving `g_sessionCookie` to XOR all `DeviceIoControl` codes), and spawns **7 worker threads**:

| Worker Thread | Cadence | Function |
| :--- | :--- | :--- |
| `scan_worker` | ~2s (rotating `tick & 7`) | VAD vs LDR diff, threads, handles, module diff, driver list, callback dump, hooks |
| `pipe_worker` | Blocking overlapped I/O | Receives `EACP` frames from service/launcher and dispatches opcodes |
| `telemetry_worker` | Batched | Compresses + encrypts reports for EOS backend |
| `integrity_worker` | ~2s (jittered) | Hashes self, game `.text`, and system DLLs |
| `input_worker` | Continuous | Mouse/keyboard hook & binned input-distribution telemetry |
| `capture_worker` | Server-gated | DXGI `OutputDuplication` + Win32 `Graphics.Capture` screenshots |
| `env_worker` | ~30s | Environmental drift check (SMBIOS, MAC, disk serial, `MachineGuid`) |

---

## 2. Pre-Flight Tool Blacklist & Error Taxonomy (`a.dll` `.rdata`)

Extracted directly from `easyanticheat_x64.unpacked.dll` (`0xf2900..0xfd400`):
- **Conflicting Anti-Cheats:** `BattlEye`, `ACE-BASE`, `EchoAC`, `MyhProt2`.
- **Cheat / Injection Tools:** `Cheat Engine`, `Xenos Injector`, `HideToolz`, `Global Hack`, `Iuebesks`, `Moonlight Engine`, `Process Hacker`.
- **Kernel / Debug / BYOVD Tools:** `WinDbg`, `LiveKD`, `PCHunter64`, `PowerTool X64`, `WIN64AST`, `Windows Kernel Explorer`, `WinD64`, `TermDD`, `CPU-Z`, `WinIO`, `RWDrv`, `WinPmem`, `WinDivert`.
- **Exploit / Hardware Checks:** `"SMEP Bypass (B)"`, `"SMEP Bypass (C)"`, `"VirtualBox Exploit"`, `"VirtualHardwares"`, `IOMMU`, `HVCI`, `Secure Boot`.
- **Launcher Error Keys (`launcher_error.*`):** `error_patched_boot_loader`, `error_kernel_modified`, `error_kernel_dse`, `error_kernel_debug`, `error_dtrace_enabled`, `error_dotlocal`, `error_driver_verifier_enabled`, `error_unrecognized_blacklisted_driver`, `error_forbidden_driver`, `error_forbidden_tool`, `error_unsigned_driver`, `error_deleted_driver`, `error_win10_22h2_required`, `error_unsupported_arm64`, `error_safe_mode`, `error_uncpath_forbidden`, `error_case_sensitive_game_path`.
- **Game Error Keys (`game_error.*`):** `error_missing_secure_core_feature`, `error_tool_forbidden`, `error_virtual`.

---

## 3. Named Pipe Protocol (`\\.\pipe\EasyAntiCheat_<session-guid>`)

- **Mode:** `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS`, overlapped I/O.
- **Frame Header (16 bytes):**
  ```c
  struct eac_pipe_frame {
      uint32_t magic;       // 'EACP'
      uint16_t opcode;      // rotated per build
      uint16_t flags;       // 0x1=ENCRYPTED (AES-GCM), 0x2=ACK_REQUIRED, 0x4=FRAGMENT
      uint32_t payloadLen;
      uint32_t crc32;       // CRC32 over wire payload (ciphertext + 16-byte GCM tag)
      uint8_t  payload[];
  };
  ```
- **Encryption:** **AES-128-GCM / AES-256-GCM** (12-byte nonce = 8-byte prefix + 4-byte frame counter; 16-byte GCM tag). Embedded TLS cipher suites in `a.dll` also include `TLS-ECDHE-RSA-WITH-AES-{128,256}-GCM-SHA{256,384}` and curves `secp256r1`, `secp384r1`, `secp521r1`, `brainpoolP256r1..512r1`.

### 3.1 Handshake Sequence
1. `HELLO` (Agent -> Launcher): `{ protocolVer, agentBuild[32], processId, bootCookie }` (plaintext).
2. `WELCOME` (Launcher -> Agent): `{ sessionId[16], ephemeralKey[32], serverTime }` (plaintext; enables `ENCRYPTED`).
3. `AUTH` (Agent -> Launcher): `{ sessionToken[] }` (encrypted).
4. `AUTH_OK` / `AUTH_FAIL`: `{ capsBitmap }` or `{ reasonCode }`.
5. `CONFIG`: `{ scan_intervals{module_s, window_s, hook_s, integrity_s, input_s}, enabled_modules_u64, frame_capture_period_s, env_check_period_s }`.

### 3.2 Steady-State Opcodes
- **Agent -> Launcher:** `HEARTBEAT`, `REPORT_FLAG`, `REPORT_MODULE_LIST`, `REPORT_VAD`, `REPORT_DRIVERS`, `REPORT_CALLBACKS`, `REPORT_SCREENSHOT` (JPEG/AVIF), `REPORT_INPUT_STATS`, `REPORT_ENV_DRIFT`, `PIPE_LOG`, `BAIL`.
- **Launcher -> Agent:** `RULES_UPDATE`, `REQUEST_SCAN`, `REQUEST_SCREENSHOT`, `KICK`, `HARD_KILL`, `REMOTE_MODULE_LOAD` (fetches RSA-signed auxiliary scanner DLL from `modules-cdn.eac-prod.on.epicgames.com`).

---

## 4. `pbrules.bin` Rule Sections

Decrypted by the service/agent (AES-GCM, RSA-signed) into 12-byte-header sections (`type`, `count`, `entrySize`):

| Type | Target | Match Key |
| :--- | :--- | :--- |
| `0x01` / `0x02` / `0x03` | Modules | SHA256 / UTF-16 suffix / Byte pattern + mask |
| `0x10` / `0x11` | Processes | UTF-16 name / SHA256 |
| `0x20` / `0x21` | Windows | Class name / Title substring |
| `0x30` / `0x31` / `0x32` | Kernel Drivers | SHA256 / Name / Signer cert SHA1 thumbprint |
| `0x40` / `0x50` | Generic | ASCII/UTF-16 strings / Byte pattern + mask |
| `0x60` | Whitelist | Authenticode signer SHA256 |
| `0x70` / `0x71` | Hardware/FW | SMBIOS anomaly list / Firmware BIOS version blocklist |
| `0x80` | Input Drivers | Aimbot-related mouse driver blocklist |

---

## 5. `EOSSDK-Win64-Shipping.dll` — Complete 57 AntiCheat Exports

- **Platform (2):** `EOS_Platform_GetAntiCheatClientInterface`, `EOS_Platform_GetAntiCheatServerInterface`
- **Client (27):** `BeginSession`, `EndSession`, `PollStatus`, `RegisterPeer`, `UnregisterPeer`, `ReceiveMessageFromServer`, `ReceiveMessageFromPeer`, `ProtectMessage`, `UnprotectMessage`, `GetProtectMessageOutputLength`, `AddExternalIntegrityCatalog`, `GetModuleBuildId`, `GetPersistentSetting`, `SetPersistentSetting`, `GetSystemConfig`, `GetSystemRequirementStatus`, `Reserved02`, plus 5 `AddNotify*` and 5 `RemoveNotify*` (`ClientIntegrityViolated`, `MessageToServer`, `MessageToPeer`, `PeerActionRequired`, `PeerAuthStatusChanged`).
- **Server (28):** `BeginSession`, `EndSession`, `RegisterClient`, `UnregisterClient`, `SetClientDetails`, `SetClientNetworkState`, `SetGameSessionId`, `ReceiveMessageFromClient`, `ProtectMessage`, `UnprotectMessage`, `GetProtectMessageOutputLength`, `RegisterEvent`, `LogEvent`, `LogGameRoundStart`, `LogGameRoundEnd`, `LogPlayerSpawn`, `LogPlayerDespawn`, `LogPlayerRevive`, `LogPlayerTakeDamage`, `LogPlayerTick`, `LogPlayerUseAbility`, `LogPlayerUseWeapon`, plus 3 `AddNotify*` and 3 `RemoveNotify*` (`ClientActionRequired`, `ClientAuthStatusChanged`, `MessageToClient`).
