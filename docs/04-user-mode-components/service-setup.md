# Service setup helper

The game-bundled [EasyAntiCheat_EOS_Setup.exe](../../samples/03_Game_EasyAntiCheat_Folder/EasyAntiCheat_EOS_Setup.exe) is an x86 console PE with fixed file version `1.5.3.0`, resource product version `1.5.3`, and the description `Easy Anti-Cheat Service (EOS)`. The PE/COFF timestamp decodes to 2026-03-17 12:40:25 UTC. Its CodeView basename matches the system-service executables, while its path, version and fingerprint identify a distinct artifact. Epic publicly identifies the executable as the service installer. [Epic Anti-Cheat Interfaces](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces) · [Windows service](windows-service.md)

## Setup actions and boundaries

The [setup log](../../samples/01_Service_and_Driver/service.log) records installation for `prod-fn`, verify-and-install requests, and uninstall requests for other recorded product identifiers. It includes administrative and non-administrative process starts and one verify-and-install operation that brackets a separate administrative install sequence. The sequence supports an **Inferred** relationship between those two process scopes. A parent-child process record would establish it directly.

Epic's public role description, the log's action labels and the binary's Windows service-control imports **corroborate** a setup role. The installed product state appears in the log as explicit “already” outcomes. The log omits a binary version and hash and does not establish that the game-bundled `1.5.3.0` image wrote its entries. **Verified** binary and log observations therefore have separate applicability.

## Error handling

Two uninstall entries pair a directory-deletion error with an already-absent product state and a final success report. This shows that diagnostic severity for a suboperation and the result of the enclosing setup action are separate fields. A repeated verification reaching success also leaves its changes to local state **Unknown**, unless the log names a change or a state snapshot shows it. The log has time-of-day fields without dates, so treat its order as file order and elapsed timing as local to a clearly matched process sequence. [Setup log](../../samples/01_Service_and_Driver/service.log) · [Component lifecycle](../10-component-lifecycle/README.md)
