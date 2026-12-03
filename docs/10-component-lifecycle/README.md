# Component lifecycle

Setup, protected launch, game networking and driver load are distinct lifecycles. The available logs provide a sequence for one protected launch and independent setup outcomes. PE metadata establishes which binary roles exist in the collection. The [evidence register](../14-evidence-register/README.md) records the strength of each association.

## Observed protected-launch sequence

The diagram follows the [18 November 2026 UTC bootstrapper log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log). It shows messages reported by one process role. Other processes can initialize during these intervals without appearing in the log.

```mermaid
flowchart TD
    Settings["Title settings and resources loaded"] --> Initialize["Loader initialized"]
    Initialize --> Response["Module retrieval response reported"]
    Response --> Module["In-game load success reported"]
    Module --> Window["Game window became visible"]
    Window --> Wait["Bootstrapper waited for game process"]
    Wait --> Exit["Bootstrapper reported exit status 0"]
```

Matching version and settings fields **corroborate** the protected-launch role of the [local wrapper](../04-user-mode-components/protected-bootstrapper.md). Matching payload size supports an **Inferred** association with the [cached module](../04-user-mode-components/client-module.md). The log contains no service or driver state change, and startup and shutdown placement for those components in this run are **Unknown**.

## Ownership of state transitions

| Lifecycle | Ownership at the architectural boundary | Evidence for this collection |
| --- | --- | --- |
| Install, verify, uninstall | Setup helper requests changes to product or service state | Individual completion outcomes in the [setup log](../../samples/01_Service_and_Driver/service.log). Exact running setup build and persistent state are unknown |
| Service start, control, stop | The SCM owns service state and dispatches control requests to a service process | Service metadata and SCM API imports give static evidence for the interface. Start and stop timing are unknown |
| Kernel load, init, unload | Windows calls driver entry and dispatch routines under the kernel privilege boundary | Verified native driver image and entry wrapper shape. Load, registration, and unload events are unknown |
| Module retrieval and launch | Protected launcher reports configuration, retrieval and game start; the game has a separate process lifetime | One dated launch log with game-window and exit messages. Exact running module hash is unknown |
| Protected multiplayer session | Epic documents an SDK client interface with session begin/end separate from process start and exit | Public contract and [local SDK export surface](../05-eos-sdk/README.md). Matchmaking state and game-specific session invocation are unknown |

Use the setup operation's final result, network response, launcher result, process exit status, SCM state and driver return status within their respective layers. A success in one layer supplies evidence for that layer's state transition. A resource version identifies an inspected binary and can be matched to a process only when the observation includes sufficient identity data. [Microsoft SCM](https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager) · [Microsoft DriverEntry return values](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/driverentry-return-values) · [Epic Anti-Cheat Interfaces](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces)

Related references include the [Windows kernel component](../03-kernel-components/README.md), [Windows user-mode components](../04-user-mode-components/README.md), and [communication architecture](../08-communication-architecture/README.md).
