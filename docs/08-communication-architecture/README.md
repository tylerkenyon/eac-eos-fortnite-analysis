# Communication architecture

[Chapter 05b](../chapters/05b_Communication_Flows.md) traces the runtime's local object coordination and all 15 public SDK message wrappers alongside the dated distribution log.

Three kinds of communication have different evidence. The launcher log records an HTTPS contact with a module distribution endpoint and an HTTP success response. The public EOS SDK API describes a game-managed exchange of opaque messages within a protected session. The local service/driver privilege boundary is inferred from binary identity and Windows roles. Its operational IPC details remain unresolved for this capture. [E02](../14-evidence-register/README.md#e02), [E11](../14-evidence-register/README.md#e11), [E13](../14-evidence-register/README.md#e13).

```mermaid
sequenceDiagram
    participant A as Game A and SDK
    participant N as Game networking
    participant B as Game B and SDK
    Note over A,B: Epic public session contract
    A->>N: Outbound SDK message
    N->>B: Deliver opaque message
    B->>B: Pass bytes to receiving SDK interface
```

In client–server mode the endpoints are a game client and the authoritative game server. In peer-to-peer mode they are game clients. The diagrams describe the public interface model. The Fortnite launch log concerns a separate delivery transaction. Its status and byte count cannot identify match-session endpoints, message schema or server-side decisions. [Epic Using Anti-Cheat](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat).

Historically reported Windows object strings are static candidates. Establishing an IPC relationship would require evidence that identifies both owners, naming and access scope, and data direction at runtime. See [system architecture](../02-system-architecture/README.md), [EOS SDK](../05-eos-sdk/README.md) and [research limitations](../15-research-limitations/README.md).
