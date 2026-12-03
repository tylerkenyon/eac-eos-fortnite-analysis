# 01 — Setup, protected launch and Windows boundaries

The November launch log, the retained setup log and the service and launcher binaries answer different parts of the boot question. Together they support a component architecture. Only the launcher log supplies a dated transition sequence for the captured Fortnite run.

## 1. Compare the three launcher images

| Image | Ordinary import DLLs | Raw executable bytes | Code-adjacent observations |
| --- | ---: | ---: | --- |
| `FortniteBootstrapper.exe` | 8 | 2,155,520 | Imports `CreateProcessAsUserW`, `CreateProcessW`, and certificate-chain and networking APIs. Adjacent INI selects `FortniteLauncher.exe`. |
| `FortniteLauncher.exe` | 1 | 3,714,048 | 48 ordinary imports from `KERNEL32.dll`, including `LoadLibraryExW` and `GetProcAddress`. No ordinary process-creation API in this image. |
| `FortniteClient-Win64-Shipping_EAC_EOS.exe` | 14 | 3,030,528 | Imports process creation, process status, module loading, sockets and certificate-chain APIs. Version resource is 2.0.0.0. |

The INI directly names the next application. It does not describe the rest of the OS process tree. The secondary image's loader APIs support an import observation and explain why import-table comparison cannot establish the next hop. The dated log names the final game executable and reports a 2.0.0 x86-64 bootstrapper. The matching version supports the protected launch role; the log has no executable digest or PID chain. The [PE dataset](pe-measurements.json), [bootstrapper INI](../../samples/02_Game_Launchers_and_SDK/FortniteBootstrapper.ini) and [launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log) allow the edges to be checked separately.

```mermaid
flowchart LR
    B["Generic Fortnite bootstrapper"] -->|"INI ApplicationPath"| L["FortniteLauncher.exe"]
    L -. "intermediate handoff unresolved" .-> W["EAC-labelled launcher image"]
    C["Settings.json"] -->|"title and deployment echoed in log"| R["Protected-launch record"]
    W -. "resource version agrees with logged loader version" .-> R
    R -->|"names executable and reports a visible window"| G["Fortnite game process"]
```

## 2. Time the observed launch

Times in this table use the opening UTC anchor and the subsequent time-of-day fields in the same log. Relative intervals are differences between message times. The separately printed 552 ms measures the producer's stated download duration.

| Source line | Timestamp | Relative to settings/log open | Recorded event |
| ---: | --- | ---: | --- |
| 1–2 | 16:41:18.901 | 0.000 s | Log opens and settings load |
| 19 | 16:41:18.945 | 0.044 s | Loader component initialized |
| 21 | 16:41:19.488 | 0.587 s | HTTP 200 |
| 22–24 | 16:41:22.214 | 3.313 s | Result 301, module initialized, launch lock released |
| 25 | 16:41:29.354 | 10.453 s | Game window becomes visible |
| 26 | 16:41:29.362 | 10.461 s | Download summary written |
| 29 | 17:04:48.705 | 23 min 29.804 s | Bootstrapper reports termination with 0 |

```mermaid
sequenceDiagram
    participant C as Captured title settings
    participant L as Bootstrapper log
    participant H as Module CDN
    participant G as Game lifecycle
    C->>L: Settings loaded at 16:41:18.901
    L->>H: Distribution request reported
    H-->>L: HTTP 200 at 16:41:19.488
    L->>L: Status 301 and lock release at 16:41:22.214
    G-->>L: Visible window at 16:41:29.354
    L->>L: Download summary at 16:41:29.362
    L->>L: Termination status 0 at 17:04:48.705
```

The log prints its download summary **after** the visible-window message. That ordering describes when the summary was written. The HTTP result, launch result, and termination status apply to distinct layers. A launcher success line cannot identify the driver initialization result or an authenticated multiplayer session.

## 3. Service family and independent setup sequence

The 1.5.9.0 service, 1.5.8.0 backup and 1.5.3.0 setup helper have **the same 245 imported symbols across nine ordinary import descriptors**, compared by DLL and symbol identity. Raw executable bytes are 716,800, 715,776 and 666,112 respectively. Their equal import surfaces coexist with distinct bytes, versions and collection roles. To distinguish those roles further, the table below checks code operands against the parsed IAT.

| Windows API | Current service | Backup | Setup | Meaning of a match |
| --- | ---: | ---: | ---: | --- |
| `StartServiceCtrlDispatcherW` | 1 | 1 | 1 | Encoded indirect call targeting the Windows service dispatcher |
| `RegisterServiceCtrlHandlerExW` | 1 | 1 | 1 | Encoded reference to registering a control handler |
| `SetServiceStatus` | 4 | 4 | 4 | Encoded references to SCM status reporting |
| `OpenSCManagerW` | 5 | 5 | 5 | Encoded references to opening an SCM handle |
| `CreateServiceW` | 2 | 2 | 2 | Encoded references to creating a service |
| `ControlService` | 1 | 1 | 1 | Encoded reference to forwarding a control request |

For each of these x86 images, the count searches executable section bytes for the absolute-memory `call` form with an operand equal to the PE-parsed import slot. The follow-up decode of the current service's dispatcher call shows a return-value test and conditional branch. The `StartServiceW` call also tests its return value and follows a separate branch on failure. These checks locate code references and control-flow edges adjacent to the call. An entry-to-call traversal for every wrapper, import-use completeness and the service name reached by a call remain open.

The [setup log](../../samples/01_Service_and_Driver/service.log) contains 65 lines. Lines 1–4 describe an elevated `install prod-fn`. Lines 5–12 record a different product identifier with a non-elevated verification process, a later elevated install process, and completion reported by both. Lines 46–61 record three successful uninstall operations, also for the other identifier. Setup line ordering is local to records and lacks calendar dates. The model below separates log association from the Windows contract. [Microsoft service entry point](https://learn.microsoft.com/en-us/windows/win32/services/service-entry-point) · [Microsoft service control manager](https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager).

```mermaid
flowchart TD
    V["Verification process reported for other product"] -->|"same setup log, lines 5–12"| A["Elevated install process"]
    A -->|"setup operation 1 completion"| F["Verification process reports operation 6 complete"]
    I["Service binaries contain SCM call sites"] -->|"Windows contract"| S["Service control manager"]
    S -->|"service process dispatch"| D["Dispatcher and control handler"]
    D -->|"service reports status"| S
    S -. "driver load in this session unresolved" .-> K["Local native driver image"]
```

## 4. Local IPC claims

The runtime derivative supplies instructions reaching normal Windows mapping, event and handle operations. This places those operations in the binary and identifies a possible shared-state boundary. It takes evidence from both sides to bind one of those objects to the service, driver or game. A mapped view does not expose an IPC frame format. For that distinction and for bounded call graphs see [Chapter 05](05_User_Mode_Runtime.md). For the native side see [Chapter 03](03_Kernel_Integration.md).
