# 03 — Windows kernel integration and evidence for enforcement

[Chapter 03a](03a_Driver_Startup_Flow.md) extends the entry analysis through both immediate callees. It identifies the first as a security-cookie helper and verifies the second transfer into an unnamed executable section.

The Fortnite capture contains an AMD64 native driver at fixed file version `3.2.0.0` and a separate x86 service at `1.5.9.0`. The original driver contains a conventional-looking entry wrapper and one loader-visible Filter Manager import. The service imports Windows service-control functions. Together these observations identify distinct user-mode and kernel-mode roles. The local logs do not connect the two sampled binary identities to a driver load in the same game session.

## 1. Driver initialization in the original executable

Disassembly of the first 44 bytes at the optional header's address of entry point yields 14 instructions, including a return at byte 43 and a following `int3` byte outside the executed return path. Both direct calls target the original `.text` section. The wrapper saves the incoming first and second register arguments, calls the first local routine, then restores those arguments before the second call. It restores its nonvolatile registers and stack on return. Between the second call and return the wrapper leaves the scalar result register untouched. Under the x64 ABI this supports pass-through of the second callee's result. The binary slice does not resolve the callee's return type or meaning.

The wrapper entry lies inside one exception-directory range. Neither direct call destination belongs to one of the recorded ranges. The directory describes unwind-relevant ranges. Both calls provide direct evidence of local branch destinations outside those ranges. The [driver image chapter](02_Driver_Image_and_Derivative.md) measures that directory independently of disassembly.

| Direct observation | Interpretation and limit |
| --- | --- |
| Two direct local calls with targets in `.text` | Verified structure of the immediate wrapper. The [startup trace](03a_Driver_Startup_Flow.md) identifies the first callee and follows the second into the driver body. |
| Initial argument values are restored before the second call | Verified register movement. Identification as a driver-object pointer and registry-path pointer follows the documented Windows entry ABI. |
| Second return register reaches the wrapper's return | Verified in the bounded slice. Whether the code eventually sets a success status or any particular error is unresolved. |
| 44 bytes also match the derivative | Verified byte identity for this slice only. Source-image analysis takes precedence beyond that bound. |

```mermaid
flowchart TD
    A["Driver PE AddressOfEntryPoint"] --> B["Save incoming argument values and prepare local frame"]
    B --> C["First direct call into .text"]
    C --> D["Restore two incoming register arguments"]
    D --> E["Second direct call into .text"]
    E --> F["Restore frame and preserved registers"]
    F --> G["Return with second callee's result register intact"]
    H["Windows x64 ABI"] -. "interprets argument and return registers" .-> D
    H -.-> G
```

The solid edges above come from manual reading of Capstone output on the original 44-byte entry slice. In the Windows model, the I/O manager supplies a driver object and registry path to `DriverEntry`, and initialization returns an `NTSTATUS`. A failed initialization requires its own cleanup because the unload callback will not be invoked for that failure. These Windows rules establish lifecycle semantics. The local log does not report the actual returned kernel status. [Original driver](../../samples/01_Service_and_Driver/EasyAntiCheat_EOS.sys) · [Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170) · [Microsoft driver objects](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/introduction-to-driver-objects) · [Microsoft DriverEntry return values](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/driverentry-return-values).

## 2. Filter Manager dependency and minifilter lifecycle

The driver's ordinary PE directory occupies 40 bytes and contains one nonzero import descriptor followed by a zero terminator. The sole named import is `FLTMGR.SYS!FltRegisterFilter`. The IAT directory spans two 8-byte slots, one for the entry and one zero terminator. Both the export and delay-import directories have size zero. This form is identical in the original and derivative. A loader must resolve a valid ordinary import dependency when loading an image. The table does not show whether an execution path calls the imported symbol.

Windows distinguishes loading the image, registering a minifilter, enabling it to filter, and attaching an instance to a volume. `FltRegisterFilter` lets a driver present its registration structure and callback declarations. `FltStartFiltering` notifies Filter Manager that the successfully registered driver is ready. An instance can then attach subject to configuration and platform state. A registration structure and an activated instance are separate pieces of evidence. No instance state or callback result was captured here.

```mermaid
flowchart LR
    subgraph Sample["Sampled original PE"]
        D["One ordinary import descriptor"]
        I["FLTMGR.SYS and one named import"]
        D --> I
    end
    subgraph Windows["Documented Windows minifilter lifecycle"]
        L["Driver entry"] --> R["Registration accepted"]
        R --> S["Driver ready to filter"]
        S --> A["An instance attaches"]
        A --> C["Selected I/O reaches registered callback"]
    end
    I -. "identifies registration API as a dependency" .-> R
```

The historic description of a “dummy import” asserted intent solely from static research. The current evidence verifies the import entry and leaves its use unresolved. An `FltStartFiltering` entry is absent from the ordinary and delay-import tables, which describe loader-visible imports. Those two directories cannot establish the absence of dynamic resolution or calls by other components. Confirmation of file-system policy would require evidence both of active registration and of behavior on relevant I/O. [Original driver](../../samples/01_Service_and_Driver/EasyAntiCheat_EOS.sys) · [Microsoft minifilter DriverEntry](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/writing-a-driverentry-routine-for-a-minifilter-driver) · [Microsoft minifilter load and unload](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/loading-and-unloading).

## 3. Service control, driver I/O and callback ownership

The original `EasyAntiCheat_EOS.exe` and the backup-named image both declare named imports for `OpenSCManagerW`, `OpenServiceW`, `CreateServiceW`, `StartServiceW`, `ControlService`, `StartServiceCtrlDispatcherW`, `RegisterServiceCtrlHandlerExW` and `SetServiceStatus`. That combination identifies SCM client APIs and the service-side lifecycle interface in both service images. It does not identify the target service of every operation. The local `service.log` records setup actions, while the 2026-11-18 bootstrapper log records title-module and launch outcomes. Neither supplies the driver image digest or a kernel result for that session.

The Windows driver object normally stores dispatch routine pointers filled during initialization, and the I/O manager uses the relevant routine to handle an I/O request. A driver may also publish an accessible device interface. That interface involves object creation, visibility and access independently of the PE export directory. A driver with no PE exports can still participate in kernel dispatch. The device objects, caller set, I/O contract and authorization for this driver remain unresolved. [Windows service component](../04-user-mode-components/windows-service.md) · [Microsoft driver object entry points](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/driver-entry-points-in-driver-objects) · [Microsoft device interfaces](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/using-a-device-interface).

```mermaid
flowchart TD
    subgraph Observed["Local artifacts"]
        E["x86 service PE declares SCM client and service-side imports"]
        P["AMD64 native driver has an entry wrapper and no export directory"]
        J["Setup and launch logs report application-level events"]
    end
    subgraph Model["Documented Windows roles"]
        SCM["Service Control Manager tracks service lifecycle"]
        IO["I/O manager owns the driver object"]
        DIS["Driver object holds registered dispatch callbacks"]
        DEV["An enabled device interface can expose a handle boundary"]
        IO --> DIS
        DEV --> IO
    end
    E -. "uses this API family at the PE dependency level" .-> SCM
    P -. "fits native Windows driver entry ABI" .-> IO
    J -. "same-session driver identity unresolved" .-> IO
```

## 4. Enforcement claims and what would substantiate them

Windows offers different callback families for process and image notifications, handle operations, registry interactions and file-system filtering. Notifications, permitted operations, enforced outcomes and subsequent reporting are separate questions. A static tag or import describes material available to the image. To connect that material to a defensive policy, identify the owning component and a reachable registration, establish registration scope, then corroborate a matching event and outcome. Measure the scope on the relevant OS and capture, since callback availability and vendor policy can vary by build and deployment.

| Area reviewed | Source-supported statement | Product conclusion for this capture |
| --- | --- | --- |
| File-system filtering | Windows separates minifilter registration, enablement, attachment and operation callbacks. The driver imports the registration API by name. | Dependency verified. Active attachment, monitored operations and decisions unresolved. |
| Process, thread and object lifecycle | Windows has callback contracts for lifecycle notifications and object operations. | No verified connection from this binary's import table or entry wrapper to a specific policy. |
| Registry notifications | Windows supports pre- and post-operation registry callbacks on registration. | The available image observations do not establish registration or a registry policy. |
| Service and shutdown | Both service binaries declare SCM control and status APIs. Windows imposes initialization failure and unload semantics at the driver layer. | Distinct lifecycle roles supported. Product-specific ordering, cleanup and exact results unresolved. |
| Load trust | The original retains an embedded certificate table. Windows Code Integrity evaluates trust at load time and can record outcomes. | Certificate structure verified. A same-session verification or load record remains unavailable. |

```mermaid
flowchart LR
    A["Import or literal in a sampled image"] --> B["Establish owning component and reachable registration"]
    B --> C["Correlate loaded build and registration state"]
    C --> D["Identify a relevant event reaching that registration"]
    D --> E["Corroborate enforcement or reporting outcome"]
    A -. "starting evidence in this chapter" .-> S["Observed dependency and entry shape"]
    E -. "requires independent session evidence" .-> U["Outcome remains unresolved here"]
```

In particular, the local binary metadata and dated application logs do not establish the earlier chapter's exhaustive statements about registered callbacks, altitude, policy outcomes or the absence of system modifications. Epic's statements about Fortnite's kernel-level protection support the product role at their stated scope. They leave the implementation and behavior of this captured driver version open. [Microsoft registry callbacks](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/registering-for-notifications) · [Microsoft thread notification contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_thread_notify_routine) · [Microsoft Code Integrity events](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/code-integrity-event-log-messages) · [Epic Fortnite requirements](https://www.fortnite.com/competitive/rules-guidelines/rules-library/new-fortnite-anti-cheat-pc-requirements-and-latest-legal-action?region=NAC).

## 5. Reproduction and cross-checks

Use pefile 2024.8.26 to parse the ordinary import table, the IAT and the export and delay-import directory sizes from the original driver. Parse the service import names independently, without attributing service-control activity based on their names. Decode 44 bytes at the original driver PE entry RVA with Capstone 5.0.7 in AMD64 mode. Record each direct call's target section, check membership in the exception table's beginning-to-exclusive-end ranges, and compare the entry slice with the derivative. Compare the dates and reported status domains in the [setup log](../../samples/01_Service_and_Driver/service.log) and the [protected-launch log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log) before drawing lifecycle links.

Continue to [02 — Image anatomy](02_Driver_Image_and_Derivative.md), [component lifecycle](../10-component-lifecycle/README.md), the [historical callbacks chapter](../03_Kernel_Callbacks_and_Enforcement.md) or the [evidence register](../14-evidence-register/README.md#e05).
