# System architecture

The Windows Fortnite capture supports four distinct architectural surfaces: game startup and configuration, runtime distribution, a local service/driver family, and the EOS SDK public API. Each surface has its own evidence and versioning.

```mermaid
flowchart LR
    CFG["Fortnite title configuration"] --> BOOT["EAC bootstrapper log"]
    BOOT --> CDN["Runtime CDN response"]
    BOOT --> GAME["Reported game launch and exit"]
    CDN -. "size agrees" .-> CACHE["Local runtime payload and sidecar"]
    subgraph Windows["Local Windows binaries"]
        SVC["x86 service family"]
        DRV["AMD64 native driver"]
        SVC -. "relationship inferred" .-> DRV
    end
    SDK["EOS SDK public interface"] --> NET["Game-managed message carriage in Epic's public model"]
```

The launch log records the settings load, CDN response and game window state. The cached file and sidecar provide a distinct byte-level consistency check. The service, setup executable and kernel driver have separate version resources and dependencies. Their co-location supports a component family, with no direct trace of the service-to-driver lifecycle in the dated session. The SDK's public surface can be measured independently of both the local service and the cached module.

| Boundary | Evidence | Scope |
| --- | --- | --- |
| Launch to distribution | [E01](../14-evidence-register/README.md#e01), [E02](../14-evidence-register/README.md#e02), [E03](../14-evidence-register/README.md#e03) | Active configuration is corroborated. Reported CDN outcome and cache consistency have distinct sources. |
| User to kernel | [E05](../14-evidence-register/README.md#e05), [E06](../14-evidence-register/README.md#e06), [E13](../14-evidence-register/README.md#e13) | Image types are verified. The setup log and native subsystem do not establish IPC usage or load sequence. |
| SDK to game networking | [E07](../14-evidence-register/README.md#e07), [E11](../14-evidence-register/README.md#e11) | API shape is corroborated against Epic documentation. Backend and private Fortnite message behavior remain unknown. |

Continue with [kernel components](../03-kernel-components/README.md), [user-mode components](../04-user-mode-components/README.md), [EOS SDK](../05-eos-sdk/README.md), [communication](../08-communication-architecture/README.md) and [lifecycle](../10-component-lifecycle/README.md).
