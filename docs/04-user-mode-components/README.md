# Windows user-mode components

For the fresh disassembly and resource lifecycle, see [Chapter 05](../chapters/05_User_Mode_Runtime.md). The measured setup and SCM relationships are in [Chapter 01](../chapters/01_Boot_Service_and_Windows_Boundaries.md).

The Fortnite collection contains four distinct user-mode roles with different evidence and version identifiers. Installation and repair maintain service state. The service can participate in Windows service control. Protected launch uses title configuration and a separately delivered module. The [EOS SDK](../05-eos-sdk/README.md) exposes a game-facing API and has its own build identity.

| Component | Evidence scope | Reference |
| --- | --- | --- |
| Windows service executable | Installed-location sample and backup, resource identity and SCM imports | [Windows service](windows-service.md) |
| Setup helper | Game-bundled installer sample and setup log | [Service setup helper](service-setup.md) |
| Protected-launch bootstrapper | Game-distributed wrapper, title settings, dated bootstrapper log | [Protected-launch bootstrapper](protected-bootstrapper.md) |
| Delivered client module | Cached payload and metadata, plus a locally transformed PE | [Cached client module](client-module.md) |

Use the [component lifecycle](../10-component-lifecycle/README.md) to compare phase outcomes and the [evidence register](../14-evidence-register/README.md) for provenance. See [Fortnite integration](../11-fortnite-integration/README.md) for the title-specific launcher artifacts.
