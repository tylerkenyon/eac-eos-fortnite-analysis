# Windows kernel component

The [image and derivative comparison](../chapters/02_Driver_Image_and_Derivative.md) and [kernel integration](../chapters/03_Kernel_Integration.md) give the fresh section, unwind and driver entry analysis.

`EasyAntiCheat_EOS.sys` is the kernel-mode image in the Fortnite sample collection. This chapter covers its binary identity, Windows integration, and the evidence for its initialization boundary. The [Windows service](../04-user-mode-components/windows-service.md) has a distinct user-mode lifecycle. The [evidence register](../14-evidence-register/README.md) links observations to artifacts.

## Binary identity

| Field | Observation |
| --- | --- |
| Original artifact | [EasyAntiCheat_EOS.sys](../../samples/01_Service_and_Driver/EasyAntiCheat_EOS.sys), 39,930,520 bytes |
| Image and version | AMD64 PE32+, Native subsystem. Fixed file version `3.2.0.0`, product-version string `3.2.0` |
| Resource description | `Easy Anti-Cheat (EOS) driver` |
| PE/COFF timestamp | 2026-11-11 08:25:16 UTC when interpreted as a timestamp |
| Debug record | CodeView PDB basename `Core.pdb`, supplied by the image metadata |
| Static dependency | One import from `FLTMGR.SYS`. The PE contains no export or delay-import table |
| SHA-256 | `70b07d9fb1e9d8a1b2b3eba16a79b317e5a0131a08b923fca31dd0dfebf59c9f` |

These fields are **Verified** by direct PE inspection. The timestamp identifies a value in this sample's header. Its release date and the mapping from this image to a particular game session are **Unknown**. A PE certificate table is present. Publisher identity and Windows load trust require cryptographic and policy validation. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

## Initialization and I/O boundary

The entry wrapper shown in the [derived assembly listing](../../samples/Unpacked_EAC/EasyAntiCheat_EOS.deobf.asm) contains two calls and returns after restoring its frame. The original and [transformed driver](../../samples/Unpacked_EAC/EasyAntiCheat_EOS.deobf.sys) have identical first 44 bytes at the PE entry point. Those bytes independently support the wrapper's immediate structure. Labels assigned to its callees by the listing remain analyst annotations. Runtime execution of the entry point and the downstream initialization sequence are **Unknown**.

Windows calls a driver's initialization routine when loading it. A driver can register entry points for I/O and resource cleanup through its driver object. These interfaces can exist without a PE export table. A device interface, when present, is a separate contract whose callers and access checks require their own evidence. [DriverEntry routine](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/writing-a-driverentry-routine) · [Driver object entry points](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/driver-entry-points-in-driver-objects) · [User-mode requests and file objects](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/end-user-i-o-requests-and-file-objects)

The Filter Manager import supports an on-disk dependency. Whether the product registers a minifilter, attaches to a volume, or handles a particular class of I/O requires additional evidence. The image documents kernel placement. The import alone establishes neither a filesystem policy nor a finding about enforcement. [Microsoft minifilter lifecycle](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/loading-and-unloading)

## Status, configuration and shutdown

Windows defines initialization success and failure through an NTSTATUS return. A driver that fails initialization must release resources acquired during its attempt. The loaded state, driver-specific configuration, failure branches and unload ordering for this image are **Unknown**. The setup log and launcher log report different application-level outcomes and do not record a kernel load or unload transition. [DriverEntry return values](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/driverentry-return-values) · [Component lifecycle](../10-component-lifecycle/README.md)

Kernel code runs with system-wide privileges. That changes the consequences of a driver fault and makes the user-to-kernel request boundary important when interpreting the [communication architecture](../08-communication-architecture/README.md). Build applicability here is limited to the original sample and its explicitly identified derivative. [Microsoft user mode and kernel mode](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/user-mode-and-kernel-mode)
