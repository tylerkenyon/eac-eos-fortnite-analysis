# 05. Usermode Agent (`easyanticheat_x64.eac`), EOS SDK ABI, and Network Protocol

> **Scope:** Complete analysis of the 57-export EOS Anti-Cheat C-ABI in [EOSSDK-Win64-Shipping.dll](file:///T:/EAC%20Reversal/02_Game_Launchers_and_SDK/EOSSDK-Win64-Shipping.dll), the unpacked usermode module [easyanticheat_x64.unpacked.dll](file:///T:/EAC%20Reversal/Analysis/Unpacked_EAC/easyanticheat_x64.unpacked.dll), and the Client-Server / P2P heartbeat & `SELF_CHECK` protocol.

---

## 1. `EOSSDK-Win64-Shipping.dll` Anti-Cheat C-ABI (57 Exports)

`EOSSDK-Win64-Shipping.dll` exposes the official Epic Online Services Anti-Cheat interface via `EOS_Platform_GetAntiCheatClientInterface` (ord `634`, RVA `0xe8fc40`) and `EOS_Platform_GetAntiCheatServerInterface` (ord `635`, RVA `0xe8fca0`), plus 55 flat C-API wrappers (ordinals `27..81`).

### 1.1 Client Interface (`EOS_AntiCheatClient_*`)
- **Lifecycle:** `BeginSession`, `EndSession`, `PollStatus`
- **Message Transport (Game <-> EAC <-> Server/Peer):**
  - `AddNotifyMessageToServer` / `ReceiveMessageFromServer`
  - `AddNotifyMessageToPeer` / `ReceiveMessageFromPeer`
  - `ProtectMessage` / `UnprotectMessage` / `GetProtectMessageOutputLength` (authenticates/encrypts game network packets)
- **Peer & Integrity Notifications:**
  - `AddNotifyClientIntegrityViolated`
  - `AddNotifyPeerActionRequired` / `AddNotifyPeerAuthStatusChanged`
  - `RegisterPeer` / `UnregisterPeer`
- **Catalog & Config:**
  - `AddExternalIntegrityCatalog` (loads `base.bin` / game file hashes)
  - `GetModuleBuildId`, `GetPersistentSetting`, `GetSystemConfig`, `GetSystemRequirementStatus`

### 1.2 Server Interface (`EOS_AntiCheatServer_*`)
- `BeginSession`, `EndSession`, `RegisterClient`, `UnregisterClient`, `SetClientDetails`, `SetClientNetworkState`, `SetGameSessionId`, `ReceiveMessageFromClient`, `AddNotifyMessageToClient`, `AddNotifyClientActionRequired`, `AddNotifyClientAuthStatusChanged`, `LogPlayerTick`, `LogPlayerUseWeapon`, `LogPlayerTakeDamage`, `LogEvent`, `ProtectMessage`, `UnprotectMessage`.

---

## 2. Unpacked `easyanticheat_x64.eac` Structure

After reversing the chain-cipher in [unpack_eac.py](file:///T:/EAC%20Reversal/Analysis/unpack_eac.py), [easyanticheat_x64.unpacked.dll](file:///T:/EAC%20Reversal/Analysis/Unpacked_EAC/easyanticheat_x64.unpacked.dll) (`ImageBase: 0x180000000`, `SizeOfImage: 0x1f4b000`) has:

| Component | Details |
| :--- | :--- |
| **Exports (5)** | `a` (`0xc56a7`), `b` (`0xc5702`), `c` (`0xc572e`), `d` (`0x208aa` — CPUID feature probe), `e` (`0xc575a`). `a/b/c/e` jump into the `r12` context cage in section `0x01e99000`. |
| **Imports (2 DLLs)** | `KERNEL32.dll` (24 funcs: `CreateThread`, `HeapAlloc`, `GetSystemTimeAsFileTime`, etc.) and `ADVAPI32.dll` (7 funcs: `OpenSCManagerW`, `OpenServiceW`, `StartServiceW`, `ControlService`, `QueryServiceConfigW`). |
| **`.data` Section** | `0x1d4dc00` bytes (~29.3 MiB), entropy `8.00` — holds encrypted/compressed integrity tables, TLS cipher suites, and runtime virtualized payloads. |
| **Embedded TLS Stack** | Plaintext cipher suite strings (`TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384`, `TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256`, etc.) for direct/pinned TLS communication without relying on hooked WinHTTP/Schannel. |

---

## 3. Session Heartbeat & `SELF_CHECK` Protocol Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Game as "FortniteClient + EOSSDK"
    participant Mod as "easyanticheat_x64.eac (Usermode)"
    participant Sys as "EasyAntiCheat_EOS.sys (Ring-0)"
    participant Svc as "EasyAntiCheat_EOS.exe (Service)"
    participant Srv as "Fortnite Dedicated Server / EOS"

    Game->>Mod: "EOS_AntiCheatClient_BeginSession(LocalUserId, Mode)"
    Mod->>Svc: "Verify Driver + TPM Attestation + base.cer"
    Mod->>Sys: "Open Shared Memory (Global\\EasyAntiCheat_EOSBin)"
    loop "Periodic Heartbeat & Integrity Challenge"
        Srv->>Game: "Encrypted Anti-Cheat Challenge (ReceiveMessageFromServer)"
        Game->>Mod: "Forward Challenge Bytes"
        Mod->>Mod: "Run Usermode SELF_CHECK (PE sections, hooks, threads)"
        Mod->>Sys: "Request Kernel Attestation & HWID/DMA Digest"
        Sys->>Sys: "Verify .text Self-Hash + Sign Digest (ECDSA-P256)"
        Sys-->>Mod: "Signed Kernel Response"
        Mod-->>Game: "AddNotifyMessageToServer(Encrypted Heartbeat)"
        Game-->>Srv: "Send Heartbeat Packet"
        Srv->>Srv: "EOS_AntiCheatServer_ReceiveMessageFromClient"
    end
    Note over Mod,Sys: "If challenge fails, times out, or integrity violated -> AddNotifyClientActionRequired (Kick)"
```

---

## 4. Emulation & Bypass Surface Summary (Why Naive Emulators Fail)

For any research into EAC emulation on Fortnite:
1. **Opaque Challenge-Response (`ReceiveMessageFromServer` -> `AddNotifyMessageToServer`):** The server sends encrypted challenges that `easyanticheat_x64.eac` decrypts inside its `r12` context cage (`exports a/b/c/e`) using keys tied to `base.bin`, `base.cer`, and session state.
2. **Ring-0 <-> Ring-3 Cryptographic Binding:** `EasyAntiCheat_EOS.sys` embeds ECDSA-P256 keys (`0x1402eaff0` / `0x1402fec70`) and hashes its own `.text` (`0x14092c398`). If the usermode module cannot obtain a valid kernel-signed response via `Global\EasyAntiCheat_EOSBin` / IOCTL, the heartbeat stalls and the EOS server fires `EOS_ACCCA_RemoveFromGame` (kick).
3. **TPM Platform Quote:** `EasyAntiCheat_EOS.exe` submits hardware quote commands via `tbs.dll` (`Tbsip_Submit_Command`), binding the machine's TPM Endorsement Key to the EOS attestation session.
