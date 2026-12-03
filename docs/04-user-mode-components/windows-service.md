# Windows service executable

`EasyAntiCheat_EOS.exe` is the service-identified user-mode executable in the system-installation sample group. The Windows Service Control Manager (SCM) maintains the database of installed services and tracks service state. A service executable can register with the dispatcher and report status to the SCM. Those interactions concern the service process. The gameplay session and the kernel image have their own lifecycles. [Microsoft SCM](https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager) · [Microsoft service programs](https://learn.microsoft.com/en-us/windows/win32/services/service-programs)

## Identity and versions

| Local artifact | Resource product version | File version | PE/COFF timestamp interpreted as UTC | SHA-256 prefix |
| --- | --- | --- | --- | --- |
| [EasyAntiCheat_EOS.exe](../../samples/01_Service_and_Driver/EasyAntiCheat_EOS.exe) | `1.5.9` | `1.5.9.0` | 2026-09-09 14:20:48 | `0bbe6d48f45fc155` |
| [EasyAntiCheat_EOS.exe.bak](../../samples/01_Service_and_Driver/EasyAntiCheat_EOS.exe.bak) | `1.5.8` | `1.5.8.0` | 2026-06-04 11:18:11 | `b289b022c438cbf6` |

Both are x86 console PE images. Each has the resource description `Easy Anti-Cheat Service (EOS)` and the CodeView PDB basename `EasyAntiCheat_EOS_Setup.pdb`. The older embedded version and the `.bak` suffix support a backup interpretation. The event that created the copy is **Unknown**. [Original acquisition notes](../00_Sample_Inventory.md) · [Artifact index](../../ARTIFACT_INDEX.md)

## Windows dependencies and interface

**Verified.** Both images import the service dispatcher, control-handler registration and service status APIs from `ADVAPI32.dll`. Both also import service creation, opening, starting and control APIs. Together with the version resources these observations **corroborate** the service role. A loader import cannot identify the entry point reached for any particular invocation.

The images also import Windows libraries for shell functions, networking, cryptography and TPM Base Services. Those imports describe possible library capabilities. They leave the associated operations, callers, records and runtime applicability **Unknown**. Neither sample has a PE export table. The documented SCM interface and the presence of service APIs give a stronger basis for placement than an inferred private protocol. [Microsoft service programs](https://learn.microsoft.com/en-us/windows/win32/services/service-programs)

## Lifecycle and configuration

The local [setup log](../../samples/01_Service_and_Driver/service.log) reports install and verify-and-install operations under the `EAC Setup` label. It is evidence of setup outcomes. The registered image path, account, service start type, driver association, configuration values and service teardown are **Unknown** for those observations because the collection provides no matching service registration or state trace. The start and control imports supply architectural context for these questions. [Component lifecycle](../10-component-lifecycle/README.md) · [Setup helper](service-setup.md)
