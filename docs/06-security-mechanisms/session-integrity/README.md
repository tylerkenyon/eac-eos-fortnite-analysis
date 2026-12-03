# Public protected-session coordination

## Overview and security objective

Allow a game to align protected connections with the anti-cheat session and act on SDK-reported state.

## Components and architectural context

In Epic's client–server model, the game client and authoritative server each integrate the relevant SDK interface. In peer mesh mode each participant has a client interface and registers peers.

## Operating principles

The game owns session and transport context. SDK callbacks indicate outbound messages and action/state changes. The networking layer delivers the opaque messages to the remote participant, which passes them to its local SDK interface.

## Platform concepts and relationships

Session handling and network carriage are application boundaries. Even when a game relays opaque data, the SDK's public contract does not describe a private wire schema or the policy behind a decision.

The local SDK surface and the remote match integration are distinct from the bootstrapper's CDN request and from Windows local IPC.

## Evidence and build applicability

[E07](../../14-evidence-register/README.md#e07), [E11](../../14-evidence-register/README.md#e11). **Corroborated** for public interface presence. **Unknown** for specific Fortnite call sites and transport.

Observed SDK file version 1.20.4310.0. The public vendor model is general EOS guidance.

## Research limitations

The workspace lacks a matching game call trace or server-side evidence. An export alone cannot establish session behavior in this title.

## Related documentation and references

[EOS SDK](../../05-eos-sdk/README.md) and [communication architecture](../../08-communication-architecture/README.md).

[Epic Anti-Cheat Interfaces](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces) and [Epic Using Anti-Cheat](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat).

## Revision history

2026-12-03 — Initial evidence-scoped chapter.
