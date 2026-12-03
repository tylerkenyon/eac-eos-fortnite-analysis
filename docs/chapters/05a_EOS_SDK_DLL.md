# 05a — EOS SDK DLL, public entry points and protected sessions

This chapter covers the local Fortnite-labelled `EOSSDK-Win64-Shipping.dll` at fixed file version `1.20.4310.0`. It follows the SDK from PE structure through the exported client and server API and then through the game-owned integration described by Epic. The binary inspection is specific to this DLL. The public session diagrams describe EOS integration and do not establish what happened in the dated Fortnite launch.

## 1. Sample identity and loader view

| Field | Measured value |
| --- | --- |
| Local artifact | `samples/02_Game_Launchers_and_SDK/EOSSDK-Win64-Shipping.dll` |
| Size | 47,839,632 bytes |
| SHA-256 | `9c9c7ef7e6cf000651afb1fdaea4eb822cabaf70da2fe9896b3f812f015e7bc5` |
| Format | AMD64 PE32+ DLL, preferred image base `0x180000000` |
| PE entry point | Image-relative `0x01a6d9f0`, in `.text` |
| Version resource | Fixed file version `1.20.4310.0`, string `1.20.4310.0-59613098@Fortnite` |
| COFF time field | 2026-10-23 18:25:17 UTC |
| Export directory | Internal library name `EOSSDK-Win64-Shipping.dll`, ordinal base 1, 1,086 named symbols, 1,068 distinct target RVAs and no forwarders across the DLL |

Values above are measured from the file. The resource identifies itself as the Epic Online Services SDK and carries a Fortnite product-version suffix. The PE time field is a build breadcrumb. Neither field dates the EAC runtime cache or the recorded game launch. [Baseline manifest](../13-artifact-analysis/baseline-sha256.tsv) · [Build chronology](../12-version-history/README.md).

### Section roles and directory placement

| Section or directory | Bytes | Static observation |
| --- | ---: | --- |
| `.text` | 27,740,417 virtual | Readable and executable. Contains the PE entry point and every anti-cheat-related export target described below. |
| `malloc_h` and `.rodata` | 2,009 and 2,240 virtual | Both carry the executable flag. Section names alone cannot establish their contents or responsibility. |
| `.rdata` | 18,782,514 virtual | Read-only section containing export, ordinary import and delay import directory records, as well as the PE TLS directory. |
| `.data` | 1,161,096 virtual / 169,472 raw | Writable image data with a larger virtual extent than raw file backing. |
| `.pdata` | 968,172 virtual | x64 exception directory. It records 80,681 distinct function starts, including all 57 anti-cheat-related export targets. |
| `.eos` and `_RDATA` | 164 and 8,968 virtual | Read-only sections. Their names and size give no feature attribution. |
| `.rsrc` and `.reloc` | 26,792 and 114,372 virtual | Contain the resource and base-relocation directories, respectively. |
| Certificate Table | 21,392 directory bytes | The PE directory points to data by file offset. The presence of these bytes alone leaves signature validity and trust unresolved. |

The PE thread-local storage directory points to a null-terminated callback array with two entries, both targeting `.text`. This is evidence of PE thread-local storage machinery, with no inference about network transport encryption or which SDK feature runs during loader initialization. The ordinary import directory has 29 library descriptors and the delay-load directory has six. Ordinary imports span sockets, Windows HTTP, trust and certificate functions and the C/C++ runtime. The six delay-load libraries are audio, media and graphics components. An executable section or a library dependency describes potential functionality at DLL scope. Assigning that functionality to a particular interface requires a call path. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

```mermaid
flowchart TB
    P["Fortnite-labelled EOS SDK PE"] --> R["Resources: SDK version and product string"]
    P --> E[".rdata: export and import directories"]
    P --> T[".text: executable code"]
    P --> U[".pdata: x64 exception entries"]
    P --> L["PE thread-local storage directory"]
    E --> N["57 anti-cheat-related names"]
    N --> T
    U -->|"matching function start for all 57"| T
    L -->|"two callback targets"| T
```

The ordinary and delay import names include no DLL named for Easy Anti-Cheat. That is a statement about these PE tables. It leaves dynamically acquired interfaces, in-process bindings and operating-system service boundaries open.

## 2. Export ABI and code layout

Read the name and ordinal from the export table, resolve each target RVA to a section, and match the target to a `.pdata` runtime-function start. In the three anti-cheat-related groups, every target is distinct, resides in `.text` and has an unwind-range entry beginning at the export RVA. The two accessors are under the platform prefix.

| Group | Names | Ordinals | Responsibility visible from public contract or name |
| --- | ---: | --- | --- |
| `EOS_AntiCheatClient_*` | 27 | 27–53 | Client-side session lifecycle, message and peer integration, callbacks, settings and diagnostics. |
| `EOS_AntiCheatServer_*` | 28 | 54–81 | Dedicated-server session and participant lifecycle, message integration, action/authentication callbacks and game event interfaces. |
| `EOS_Platform_GetAntiCheat*Interface` | 2 | 634–635 | Acquire the public client or server interface from a platform handle. |

For this build, three meaningful counts are 55 `EOS_AntiCheat*` exports, two platform accessors, and 57 together. Ordinals are measured in this file and should not be treated as a stable version-independent contract. The full SDK has 18 fewer distinct target RVAs than named exports. That aliasing count is DLL-wide. All 57 targets in the measured anti-cheat groups are distinct. [Evidence register E07](../14-evidence-register/README.md#e07).

| Interface slice | Client | Server |
| --- | --- | --- |
| Session changes | `BeginSession`, `EndSession`, `PollStatus` | `BeginSession`, `EndSession`, `SetGameSessionId` |
| Participants | `RegisterPeer`, `UnregisterPeer` | `RegisterClient`, `UnregisterClient`, `SetClientDetails`, `SetClientNetworkState` |
| Incoming message handling | `ReceiveMessageFromServer`, `ReceiveMessageFromPeer` | `ReceiveMessageFromClient` |
| Notification pairs | Five pairs for integrity status, server or peer message, peer action and peer authentication status | Three pairs for client action, client authentication status and message to client |
| Explicit message helpers | `ProtectMessage`, `UnprotectMessage`, `GetProtectMessageOutputLength` | Same three suffixes on the server interface |
| Remaining names | `AddExternalIntegrityCatalog`, `GetModuleBuildId`, `GetPersistentSetting`, `SetPersistentSetting`, `GetSystemConfig`, `GetSystemRequirementStatus`, `Reserved02` | `RegisterEvent`, `LogEvent`, two round event names, seven player event names |

Here, “integrity status” denotes the `ClientIntegrityViolated` notification name. “Game event” refers to the observed `LogGameRound*` and `LogPlayer*` names and does not establish whether this Fortnite build calls them or what is transported. A reserved name gives inventory evidence only. Grouping sums to 27 client and 28 server functions. The two platform accessors sit outside those groups.

## 3. Static analysis of the public wrappers

PE entry addresses are image-relative and point into ordinary executable code. The measurements below end at the corresponding `.pdata` function end. This sidesteps alignment padding and nearby helper code. The analysis decoded bytes with Capstone in 64-bit mode and inspected branch paths and return shapes within the measured range.

| Public entry point | Ordinal | RVA | Function span | Directly observed dispatch shape |
| --- | ---: | ---: | ---: | --- |
| `EOS_AntiCheatClient_BeginSession` | 33 | `0x00e75010` | 52 bytes | Checks two inputs for null and calls through the interface object on the accepted branch. |
| `EOS_AntiCheatClient_EndSession` | 34 | `0x00e75080` | 52 bytes | Same validation and return structure, with a different interface dispatch target. |
| `EOS_AntiCheatServer_BeginSession` | 57 | `0x00e75a20` | 52 bytes | Parallel wrapper shape on the server interface. |
| `EOS_AntiCheatServer_EndSession` | 58 | `0x00e75a90` | 52 bytes | Parallel wrapper shape on the server interface. |
| `EOS_AntiCheatClient_AddNotifyMessageToServer` | 30 | `0x00e74c00` | 53 bytes | Checks handle/options/callback argument registers, dispatches indirectly, and has a zero return on its rejected branch. |
| `EOS_AntiCheatClient_RemoveNotifyMessageToServer` | 47 | `0x00e74c70` | 42 bytes | Checks the handle and returns without a result on the rejected path, otherwise dispatching through the interface. |
| `EOS_Platform_GetAntiCheatClientInterface` | 634 | `0x00e8fc40` | 47 bytes | Checks the platform handle, returns zero on the rejected path and dispatches through the platform object otherwise. |
| `EOS_Platform_GetAntiCheatServerInterface` | 635 | `0x00e8fca0` | 47 bytes | Same shape with a different platform interface dispatch target. |

In each of the four Begin/End exports, the accepted path passes through a handle dereference, obtains a dispatch-table pointer and makes one indirect call. No extra return-code translation appears between that call and the wrapper return. The other branch optionally calls a nearby helper, sets the same immediate return value in each of the four wrappers, and returns. This directly supports a two-layer boundary between parameter checks at the C export and behavior performed by the interface implementation. It leaves the final implementation, status diagnostics and any cross-component activity at that second layer unresolved.

```mermaid
flowchart TD
    S["Public BeginSession or EndSession export"] --> H{"Handle and options present?"}
    H -->|"No"| F["Wrapper rejection branch"]
    F --> D["Optional helper call"]
    F --> R["Return wrapper status"]
    D --> R
    H -->|"Yes"| O["Resolve interface object from handle"]
    O --> I["Indirect call via interface dispatch table"]
    I --> T["Return result from interface call"]
```

The callback registration example checks one further argument and has its own failure return shape. Removal uses its own dispatch entry and a void return path. This matches the different public roles of obtaining a notification registration and later ending it. It does not establish that notifications are wired up by any specific Fortnite caller. [Epic Using Anti-Cheat](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat).

```mermaid
flowchart LR
    G["Game owns platform handle"] --> GC["Client accessor"]
    G --> GS["Server accessor"]
    GC --> CH["Client interface handle"]
    GS --> SH["Server interface handle"]
    CH --> B["Client session or notification wrapper"]
    SH --> C["Server session or notification wrapper"]
    B --> IC["Client interface dispatch"]
    C --> IS["Server interface dispatch"]
```

The export names and handle roles come from the binary and the public API respectively. The diagram ends at interface dispatch because following these wrapper bytes alone cannot identify the resolved runtime receiver.

## 4. Dedicated-server integration

Epic documents this mode for a game with an authoritative server. Both game processes use the SDK and open a protected session on their respective interfaces. The server registers each participant while that participant is in the corresponding client-side protected session. This establishes the lifecycle relationship the game must maintain when participants arrive, leave or are removed. The [public using guide](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat) explains notification registration, lifetime and message carriage. The [public interface overview](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces) describes the network-mode split.

```mermaid
sequenceDiagram
    participant C as Game client and client interface
    participant S as Authoritative server and server interface
    Note over C,S: Public EOS lifecycle
    S->>S: Start protected server session
    C->>C: Begin client protected session
    C->>S: Join game session
    S->>S: Register that client with the server interface
    Note over C,S: Exchange opaque anti-cheat messages
    C->>S: Leave or be disconnected
    S->>S: Unregister that client
    C->>C: End client protected session
    S->>S: End server session when it closes
```

The registration interval is a window of association, rather than a statement that authentication has already completed. Authentication-status and action-required notifications represent different events. Epic's public contract leaves the surrounding game responsible for applying an appropriate action such as removal. A launcher success record cannot attest to any of these session transitions. [Communication architecture](../08-communication-architecture/README.md) · [Fortnite integration](../11-fortnite-integration/README.md).

### Message ownership

The sending interface signals data through a callback. The game attaches it to the relevant session or participant context and transports the opaque bytes to the remote game endpoint. The receiving game passes the bytes and relevant context to the corresponding SDK entry point.

```mermaid
sequenceDiagram
    participant CS as Client SDK
    participant CG as Client game and network
    participant SG as Server game and network
    participant SS as Server SDK
    Note over CS,SS: Public EOS message carriage
    CS->>CG: MessageToServer callback
    CG->>SG: Deliver opaque SDK bytes
    SG->>SS: ReceiveMessageFromClient
    SS->>SG: MessageToClient callback
    SG->>CG: Deliver opaque SDK bytes to that client
    CG->>CS: ReceiveMessageFromServer
```

The callback and receive pairing establishes which interface produces and consumes the SDK's messages. It gives no evidence that an HTTPS request in the bootstrapper log carried them, or that named message helper exports are used internally for this particular game path. Relevant context and callback ownership belong to the public integration. Packet representation, receiver implementation and active Fortnite configuration are unknown in the sampled corpus. [Epic Using Anti-Cheat](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat).

## 5. Peer-to-peer integration

In the public peer mode, each game endpoint obtains a client interface for its local user and registers participating peers against that interface. Both message directions use the peer-specific notification and receiving entry points. An authentication-status callback reports state for a peer; a peer-action notification asks the game to apply a response appropriate to the topology. The eligible response and its coordination are owned by the game. [Epic Using Anti-Cheat](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat).

```mermaid
flowchart TB
    A["Peer A begins client protected session"] --> AP["A registers B"]
    B["Peer B begins client protected session"] --> BP["B registers A"]
    AP --> AM["A's MessageToPeer notification"]
    BP --> BM["B's MessageToPeer notification"]
    AM --> NB["Game A transports bytes to B"]
    BM --> NA["Game B transports bytes to A"]
    NB --> BR["B's ReceiveMessageFromPeer"]
    NA --> AR["A's ReceiveMessageFromPeer"]
    BR --> BS["B's SDK evaluates peer state"]
    AR --> AS["A's SDK evaluates peer state"]
```

On teardown, each participant unregisters peers that have left and ends its own client session when it leaves. Callback removal is a separate resource-lifetime responsibility when their receiving code becomes invalid. The DLL's peer names show this build exports both message directions and both registration directions. The public contract explains their roles. The local corpus does not establish whether Fortnite used this mode during the captured launch.

## 6. Verification boundaries and reproducibility

1. Read the sampled file as bytes and match the SHA-256 and length in §1. No SDK code execution is required.
2. With `pefile`, parse the export, import, delay import, resource, exception and TLS directories. Count export names by exact prefix. For the selected exports, record target RVAs, section membership and exception-directory ranges. Check the PE thread-local storage callback array to its null terminator.
3. With Capstone x86-64 mode, disassemble only the selected export's bytes from its exception-directory begin to end and classify branch predicates, call forms and returns. Treat the public wrapper and its unresolved indirect target as separate layers.
4. Reconcile the client/server registration and message names against Epic's public documentation. The observed export and public contract corroborate interface availability without identifying the game's real call graph.

| Claim tested | Result |
| --- | --- |
| This SDK exports both anti-cheat interfaces | **Verified.** The PE has 55 AntiCheat-prefixed exports and two platform getters. |
| The selected entries are merely forwarder strings | **Disproved for this sample.** Every target in the group is an in-image executable RVA. Eight selected functions additionally have decoded wrapper code. |
| The selected Begin/End wrappers perform their own complete session processing | **Unsubstantiated.** The measured wrapper performs argument checks and indirect interface dispatch. |
| The SDK statically imports the delivered EAC runtime | **Unsubstantiated.** The measured ordinary and delay-load import descriptors do not name it. Dynamic bindings and runtime objects were not identified by this test. |
| The historical log establishes SDK session mode or active detection state | **Unknown.** The observed event is a launch outcome rather than a protected session trace. |

Reproduced on 2026-12-03 with pefile 2024.8.26 and Capstone 5.0.7. Public SDK behavior was checked against the official Epic documentation through Context7. Related chapters cover [local component lifecycles](../10-component-lifecycle/README.md), [research methodology](../01-research-methodology/README.md), and [claims outside the present evidence](../15-research-limitations/README.md).
