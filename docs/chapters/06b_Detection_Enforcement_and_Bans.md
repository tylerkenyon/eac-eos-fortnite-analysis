# 06b — Detection diagnostics, session actions and bans

The local runtime contains code references to security-related diagnostics, and the SDK contains separate action-notification and sanction-management surfaces. The sampled logs supply launch and setup outcomes. A message that the binary can produce, an action request, a match removal and an enforced account sanction require different evidence.

## 1. Detection-related diagnostics proven by code reference

This analysis uses the same runtime derivative measured in [Chapter 05](05_User_Mode_Runtime.md), SHA-256 prefix `c88e0df5cbc8ce30`. Each example below resolves an exact NUL-terminated key in `.rdata` from a decoded RIP-relative instruction. The instruction loads the key into an x64 integer argument register within a few instructions of a call. The containing exception range was decoded from its start in each case. The English bundle independently supplies the corresponding diagnostic wording.

| Diagnostic category | Key found in the runtime and the English bundle | Static result |
| --- | --- | --- |
| Launch success, control observation | `launcher_error.success_loaded` | One decoded key reference. The same English text occurs as the dated status-301 message. |
| Generic security violation | `launcher_error.error_game_security_violation` | One decoded key reference in the same exception-table range as the success key. The resource renders a violation message with a substitution field. |
| Forbidden-tool diagnostic | `game_error.error_tool_forbidden` | One decoded key reference in that same range, associated with a nearby call. |
| Missing platform feature | `game_error.error_missing_secure_core_feature` | One decoded key reference in a different exception range. The resource renders a requirement message with a substitution field. |
| Certificate validation | `launcher_error.error_certificate_validation` | One decoded key reference in a separate, short exception range. |

The common range for success, a generic violation and a forbidden-tool message is evidence of co-located diagnostic handling. It does not establish a common detector or identical callers. The English bundle gives category labels. The supplied logs contain the launch success but no corresponding occurrence of the other four entries. The sampled driver image does not supply a correlated trigger or callback result for these diagnostic paths. [Runtime DLL analysis](05_User_Mode_Runtime.md) · [English localisation](../../samples/03_Game_EasyAntiCheat_Folder/Localization/en_us.cfg) · [Kernel integration](03_Kernel_Integration.md).

```mermaid
flowchart LR
    R["Diagnostic strings in runtime .rdata"] -->|"code uses exact string address"| C["Decoded call-side reference"]
    R -->|"same namespace and key"| U["English diagnostic text"]
    U -->|"success string corroborated"| S["Captured launch result 301"]
    U -->|"several failure categories also present"| F["Potential diagnostic output categories"]
    F -. "would need caller, occurrence and result" .-> D["Attributed detection decision"]
```

## 2. SDK action and account sanction surfaces

The SDK export directory groups action and result observation separately from behavior reports and account sanctions. All of the listed anti-cheat notification registrations, sanction operations and the behavior-report entry are named code exports with x64 function starts. Their names give the categories the ABI exposes.

| Surface | Verified names and grouping | What the capture establishes |
| --- | --- | --- |
| Local client integrity notification | `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` and its paired removal | A client-facing subscription interface for an integrity-violation event |
| Peer session action and auth state | `AddNotifyPeerActionRequired` and `AddNotifyPeerAuthStatusChanged`, plus their paired removals | Separate peer-side action and authentication-status notifications in the anti-cheat client family |
| Server session action and auth state | `AddNotifyClientActionRequired` and `AddNotifyClientAuthStatusChanged`, plus their paired removals | Separate server-side action and authentication-status notifications in the anti-cheat server family |
| Player behavior report | `EOS_Platform_GetReportsInterface` and `EOS_Reports_SendPlayerBehaviorReport` | A reports handle and a report submission interface with independent executable entries |
| Account sanctions | `EOS_Platform_GetSanctionsInterface` and five `EOS_Sanctions_*` exports. Their names cover querying active sanctions, counting, copying, releasing a copied record and creating an appeal. | A sanctions-facing interface. Session actions remain separate at the export boundary. |

The log collection provides neither a captured callback nor a recorded sanction query. An action required can therefore be identified as an interface class without assigning its reason or claiming the title took any particular action in the observed session. [SDK ABI analysis](05a_EOS_SDK_DLL.md) · [Launch and setup logging](06a_Logging_and_Reporting.md).

```mermaid
flowchart TD
    E["Sampled EOS SDK export directory"]
    E --> I["Anti-cheat notification APIs"]
    E --> R["Behavior-report APIs"]
    E --> S["Account sanction APIs"]
    I --> I2["Integrity, auth-status and action-request event classes"]
    R --> R2["Report submission interface"]
    S --> S2["Sanction query, record and appeal operations"]
    I2 -. "requires game and service evidence to connect" .-> S2
    R2 -. "requires a linked review and outcome" .-> S2
```

## 3. Trace the permanent-ban message without assuming a ban decision

The original sampled SDK, SHA-256 prefix `9c9c7ef7e6cf0006`, contains one exact NUL-terminated ASCII string **`Client is permanently banned`** in `.rdata`. Two distinct RIP-relative `LEA` instructions in executable `.text` reference its first byte. They occur in separate x64 exception-table ranges of 1,851 and 1,820 bytes. Decoding from each range start reaches the reference as an instruction boundary. Both local slices then copy state and test a value before subsequent calls. This is stronger than a loose keyword hit and places a permanent-ban message in two executable code contexts. The surrounding references alone do not identify the policy engine, a server response, or an account sanction recorded for the captured launch.

One might encounter the word “banned” at several stages. Use the evidence needed for the stage being claimed:

| Proposed conclusion | What would establish it | Status in this capture |
| --- | --- | --- |
| Binary can represent a permanent-ban message | A literal plus confirmed references from executable code | **Verified** in the sampled SDK |
| EAC reported a particular violation to a client or server | An attributed diagnostic event or callback tied to a session | **Unknown**. The two retained logs are setup and launch records. |
| Game removed a player or denied entry | Session record or player-facing outcome attributed to the same action | **Unknown**. The dated launch proceeds to window visibility and exits with 0. |
| Account received a sanction | Account-scoped sanction result or service decision linked to the relevant event | **Unknown**. No matching record is present. |
| Specific timing, duration, detection trigger or ban policy | Correlated decision and enforcement records for a known build and session | **Unknown**. The message and exports cannot establish those relationships. |

A whole-word search across the 65 setup and 29 launcher lines returned no match for `ban`, `banned`, `sanction`, `kick`, `kicked` or `violation`. That negative result covers the retained text only. The capture does not include the authoritative account history. [Setup log](../../samples/01_Service_and_Driver/service.log) · [Launch log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log).

```mermaid
flowchart LR
    A["One SDK ban-message literal"] -->|"two verified executable references"| B["Code can select or represent the message"]
    B -. "needs a session event" .-> C["Message or action observed in a match"]
    C -. "needs the game outcome" .-> D["Removal or denied entry"]
    C -. "needs account-scoped decision evidence" .-> E["Account sanction"]
    F["Setup and launch logs"] -->|"captured outcomes at their own layer"| G["Install, launch and process status"]
```

### Reproduction

Parse the SDK ordinary export table, keep the full prefixes in the grouping above, and compare their target RVAs to x64 exception entry starts. For literals, match exact NUL boundaries in `.rdata`, locate RIP-relative references in `.text`, and verify each instruction by decoding from its enclosing exception record. For the negative log check, search the two retained files case-insensitively using word boundaries and verify their overall record counts. See [the communication chapter](05b_Communication_Flows.md) before attributing an observed status to a particular layer.
