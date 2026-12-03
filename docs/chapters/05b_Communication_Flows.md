# 05b — Communication boundaries and observed flows

The capture supports three different communication flows. One is dated and observed in the launcher log. One is a native Windows resource lifecycle recovered from the derived runtime. The third is a public SDK integration flow, with entry-point behavior verified in the sampled SDK. Each uses different state and return values.

| Boundary | Primary evidence | Supported conclusion |
| --- | --- | --- |
| Bootstrapper and module distribution | Dated `anticheatlauncher.log`, cached outer payload and metadata sidecar | The bootstrapper reports a CDN response and a download of a size that agrees with the cache. The sidecar identifies the local payload bytes. |
| Runtime and Windows objects | Resolved native call instructions in the derived `a.dll` | Local code acquires event handles, opens a mapping and maps a view. Separate code signals, waits, unmaps and closes saved resources. |
| EOS SDK and game networking | Fifteen decoded public message wrappers from the Fortnite-labelled SDK and Epic's published integration contract | The wrappers validate top-level arguments and delegate. The game owns network carriage of the SDK's opaque data in the public contract. |

## 1. Network activity in the dated launcher record

All listed timestamps are in the stream opened at 16:41:18 UTC on 2026-11-18. Event deltas below are differences between printed timestamps. They measure the interval between log entries.

| Line | Printed time | Entry and result | Time since previous row |
| ---: | --- | --- | ---: |
| 20 | 16:41:18.947 | Bootstrapper announces an HTTPS CDN request for the configured product, deployment and Windows architecture. | — |
| 21 | 16:41:19.488 | Bootstrapper reports successful connection and HTTP status 200. | 0.541 s |
| 22 | 16:41:22.214 | Bootstrapper records loader result 301 and reports that the module loaded in-game. | 2.726 s |
| 25 | 16:41:29.354 | Bootstrapper reports that the game window became visible. | 7.140 s |
| 26 | 16:41:29.362 | Download summary reports 32,524,216 bytes transferred in 552 ms. | 0.008 s |
| 29 | 17:04:48.705 | Bootstrapper records termination with status 0. | 23 min 19.343 s |

The 552 ms value is the transfer duration reported by the producer. The 541 ms value measures two printed log entries, and the download summary itself appears after the visible-window line. These event times do not identify the exact body-receipt boundary or show when signature evaluation, cache writes or launch work occurred. The sidecar contains a SHA-1 and an ETag, and the local outer payload matches the sidecar SHA-1. Its byte count matches the download summary. The log has no response-body digest or loaded-image digest to complete that correlation. [Dated launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log) · [Cache sidecar](../../samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac.metadata) · [Inventory and lineage](00_Sample_Inventory_and_Lineage.md).

```mermaid
sequenceDiagram
    participant B as Bootstrapper log
    participant H as Distribution response
    participant G as Game window
    B->>H: Request announced at 16:41:18.947
    H-->>B: HTTP 200 recorded at 16:41:19.488
    B->>B: Loader result 301 at 16:41:22.214
    G-->>B: Window visibility recorded at 16:41:29.354
    B->>B: Transfer summary emitted at 16:41:29.362
    Note over B,H: Order of log entries
```

At binary scope, the protected launcher declares 25 ordinary imports from `WS2_32.dll`. The EOS SDK declares 45 from `WS2_32.dll` and two from `WINHTTP.dll`. The derived runtime's two ordinary dependency descriptors name `KERNEL32.dll` and `ADVAPI32.dll`. These are file-level dependency observations. They provide no call-chain linkage from a socket or HTTP import to a dated log entry, and demonstrate no particular SDK callback's network path. The HTTPS URL records the expected scheme. The capture has no negotiated TLS parameters or remote certificate chain. [Saved PE measurements](pe-measurements.json) · [Runtime and SDK identities](05_User_Mode_Runtime.md).

## 2. Native Windows resource coordination

In recovered `a.dll` with SHA-256 prefix `c88e0df5cbc8ce30`, the function-table interval used for the mapping analysis contains three direct `OpenEventW` references and one direct reference each to `OpenFileMappingW`, `MapViewOfFile`, `SetEvent` and `WaitForSingleObject`. These counts come from decoded RIP-relative call operands resolved against the parsed PE import slots. They describe the measured function-table interval. Another interval resolves to `CreateEventW`, with no proven identity match to the three event opens.

The following data-flow observations distinguish acquisition, use and release. All come from the sampled image at rest.

| Observed fragment | Control or data flow | What this establishes |
| --- | --- | --- |
| Event acquisition | The code branches on whether state already holds a handle. It checks the output of each observed open path. One result is written to a saved field before the null test. | There are branches for existing state and unavailable handles, with more than one event handle under management. |
| Mapping handle to view | The result of `OpenFileMappingW` is stored and checked, then supplied as the first argument to `MapViewOfFile` on the non-null path. | The instructions establish a direct handle-to-view relationship. A name or an import alone would not establish that. |
| Use of view | The view pointer is saved in its own field and checked for null. A fall-through path reads from the view and uses the value in a comparison. | The mapping is used as data, after the successful-acquisition guard. The comparison alone does not establish a complete message format, peer identity or authorization model. |
| Signal and wait | `SetEvent` gets its argument from a saved local value and has a branch on its Boolean result. The wait on the success path takes its handle from a different operand source and separates the signaled result from other results. | There is an explicit signal-and-wait pattern. Operand provenance within this window does not show which process owns the peer state or establish that the handles are different objects. |
| Release | A separate function-table interval conditionally calls `SetEvent`, then checks four adjacent saved fields. It closes a handle, unmaps a view, closes the corresponding mapping handle, and closes another handle on the respective present-resource branches. Each release is followed by clearing its field. | The view and mapping handle have distinct lifetimes. The release routine performs state-dependent cleanup. The conditions that invoke it in a historical run remain unknown. |

The wait also has a distinct role elsewhere in the same DLL. A different path calls `WaitForSingleObject`, calls `GetExitCodeProcess` with an output pointer, and closes the same process handle supplied to the exit-code call. A wait by itself is insufficient to classify synchronization with a peer. The subsequent exit-code request identifies the process-lifecycle context in this second fragment. [Runtime disassembly and bounded windows](05_User_Mode_Runtime.md#4-windows-service-control-and-process-lifecycle) · [Mapping and release window](05_User_Mode_Runtime.md#5-mapping-signalling-and-associated-cleanup) · [Microsoft wait semantics](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject) · [Microsoft mapping lifetimes](https://learn.microsoft.com/en-us/windows/win32/memory/closing-a-file-mapping-object).

```mermaid
flowchart TD
    E["Acquisition fragment: inspect saved event state"]
    E --> EO{"Existing handle present?"}
    EO -->|"use existing state"| EC["Continue on applicable branch"]
    EO -->|"open path"| OP["Open event and test result"]
    OP --> EC
    M["Mapping fragment: open mapping and save handle"] --> MH{"Mapping handle present?"}
    MH -->|"yes"| V["Map view with same handle"]
    MH -->|"no"| MF["Mapping-handle failure branch"]
    V --> VA{"View present?"}
    VA -->|"yes"| U["Save and use view data"]
    VA -->|"no"| VF["View-acquisition failure branch"]
    EC -. "same function-table interval" .-> M
```

```mermaid
flowchart LR
    subgraph Coordination["Signal and wait fragment"]
        A["SetEvent"] --> B{"Signal succeeded?"}
        B -->|"yes"| W["Wait on handle loaded from separate operand"]
        W --> Q{"Signaled result?"}
        Q -->|"yes"| S["Signaled branch"]
        Q -->|"other"| Y["Separate result handling"]
        B -->|"no"| F["Signal failure branch"]
    end
    subgraph Release["Release fragment"]
        J["Conditionally signal saved event"] --> V["Release present resources"]
        V --> X["Unmap view and close mapping handle"]
        X --> C["Clear saved fields as each resource is released"]
    end
    S -. "release caller and execution order unproven" .-> J
```

These fragments establish local Windows object use and data flow. An attributed peer relationship would need evidence linking creation, access and use on both sides. The native calls do not identify a driver device, an active driver-to-process message contract or an exchange in the dated run. [Kernel integration](03_Kernel_Integration.md).

## 3. Public SDK message boundary

In the sampled `EOSSDK-Win64-Shipping.dll` at fixed file version `1.20.4310.0`, I selected the 15 anti-cheat exports whose names contain `Message`. I independently decoded each range from the export RVA to the corresponding x64 exception-table end. All 15 contain one indirect call on the accepted path and two returns in their ranges. Each accepted path restores its stack frame and returns directly after dispatch, with no wrapper-side translation of the call's scalar result. The table counts explicit argument-register null checks, excluding a separate conditional helper on the rejection path.

| Public wrapper family | Count | Function spans | Argument null checks | Rejected-path result shape |
| --- | ---: | --- | ---: | --- |
| Add message notification | 3 | 53–54 bytes | 3 | Zeros output register |
| Remove message notification | 3 | 42 bytes | 1 | Returns without constructing a scalar result |
| Receive message | 3 | 52–55 bytes | 2 | Returns a common immediate SDK status |
| Get protection output length | 2 | 57–60 bytes | 3 | Returns the same common immediate SDK status |
| Protect or unprotect message | 4 | 62–65 bytes | 4 | Returns the same common immediate SDK status |

The relative shape difference is meaningful. Notification registration, removal and message processing have different public boundary checks in this build. Validation at this boundary says nothing about a specific Fortnite caller reaching it, the kind of session in which it was reached or the disposition of received data. The six explicit message helper exports show the helper interface exists. Determining that a game calls one as part of a transport requires a caller or network capture tied to the game. [SDK identity, reference measurements and method](05a_EOS_SDK_DLL.md) · [Public client API](https://dev.epicgames.com/docs/api-ref/interfaces/anti-cheat-client).

```mermaid
flowchart TD
    P["Public SDK message wrapper"] --> V{"Explicit arguments present?"}
    V -->|"accepted"| H["Load interface dispatch target"]
    H --> I["One indirect call"]
    I --> R["Restore stack and return"]
    V -->|"rejected"| O["Optional helper on rejected branch"]
    O --> S["Family-specific return shape"]
```

Epic's dedicated-server model has a game client and authoritative server with separate SDK interfaces. The public outbound callback delivers data to game code on the sending side. Game networking transports the opaque data, and the remote game process hands it to its receiving SDK interface. Peer mode uses the client peer callback and receiving function on both sides. The export names below are directly present in the sampled PE. The ownership of the relay comes from the public integration contract.

| Public direction | Sender supplies bytes through | Receiver hands bytes to |
| --- | --- | --- |
| Client to authoritative server | Client `MessageToServer` notification | Server `ReceiveMessageFromClient` |
| Authoritative server to client | Server `MessageToClient` notification | Client `ReceiveMessageFromServer` |
| Peer to peer | Client `MessageToPeer` notification | Remote client `ReceiveMessageFromPeer` |

```mermaid
flowchart LR
    A["Sending SDK interface"] -->|"public callback"| B["Sending game code"]
    B -->|"game-owned transport of opaque bytes"| C["Receiving game code"]
    C -->|"public receiving export"| D["Receiving SDK interface"]
    E["Launcher CDN and cached module"] -. "separate distribution activity" .-> A
```

The observed CDN activity identifies a distribution transaction. The game-owned relay is a public integration pattern supported by the SDK's exports. The Windows handle/view fragments show an in-process part of a local object lifecycle. No common transaction identifier or complete local peer trace connects all three. The recorded launch therefore gives no basis to assign a Fortnite session topology, message encoding, detector report or account outcome. [Epic integration guide](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat) · [Launch and service flow](01_Boot_Service_and_Windows_Boundaries.md).

## 4. Reproduce the checks

1. Confirm the file identities from the [baseline manifest](../13-artifact-analysis/baseline-sha256.tsv). Parse the runtime import slots and AMD64 exception-directory rows with pefile 2024.8.26. In the function intervals noted in the [runtime chapter](05_User_Mode_Runtime.md), decode AMD64 code with Capstone 5.0.7 and match each RIP-relative call operand to its known import slot. Check the data operand and conditional branch after each selected call.
2. In the SDK's named export table, select the anti-cheat names containing `Message`. Match their entry RVAs to the AMD64 exception entries and decode each bounded range. Count argument-register tests and return sites within the wrapper bodies.
3. Read the numbered log lines in order and calculate differences from the printed time of day. Compare the logged body count with the cache file size and hash the local file against the expected digest in the sidecar. Retain the body-size correlation and digest verification as separate observations.
