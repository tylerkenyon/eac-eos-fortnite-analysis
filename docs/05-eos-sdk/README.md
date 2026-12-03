# EOS SDK anti-cheat interfaces

The [binary chapter](../chapters/05a_EOS_SDK_DLL.md) verifies export targets and decodes representative public wrappers in the local DLL.

The local `EOSSDK-Win64-Shipping.dll` is an AMD64 DLL with fixed file version `1.20.4310.0` and product-version string `1.20.4310.0-59613098@Fortnite`. Its 1,086 named exports include 27 client and 28 server functions beginning with `EOS_AntiCheat`. Two platform interface accessors bring the anti-cheat-related total to 57 under the broader definition. [E07](../14-evidence-register/README.md#e07).

## Developer-facing boundary

Epic's dedicated-server model uses both interface handles. The game client opens a protected session, and the authoritative server registers the client for its session. Outbound SDK callbacks supply opaque bytes for the game's networking layer to carry. The receiving game side presents the bytes to its SDK interface. The SDK can report an authentication transition or an action required on the client. In the public peer-to-peer mesh model, each participant uses the client interface to register peers and exchange messages. [Epic interface overview](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces). [Epic Using Anti-Cheat](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat).

The public API defines handle acquisition, session lifecycles and callback ownership. It is useful when reviewing where a game's code hands control or data to the SDK. This capture leaves the concrete Fortnite call sites and local SDK-to-runtime binding unresolved. The [communication architecture](../08-communication-architecture/README.md) distinguishes game transport from runtime delivery. The [version history](../12-version-history/README.md) distinguishes the SDK resource version from the EAC driver and loader versions.

Public reference retrieved through Context7 using the Epic Online Services source index on 2026-12-03. Local counts were taken directly from the sampled DLL.
