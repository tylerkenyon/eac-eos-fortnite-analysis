# 06 — Diagnostics, integrity boundaries and case studies

Continue to [06a — Logging and reporting](06a_Logging_and_Reporting.md) for decoded record-format references and [06b — Detection, enforcement and bans](06b_Detection_Enforcement_and_Bans.md) for diagnostic branches, action interfaces and the SDK ban-message path.

This chapter follows the shape of the historical detection catalogue while giving each research question an evidence chain. The corpus supports direct case studies in launch reporting, title trust material, session APIs and platform diagnostics. It supports progressively weaker claims about individual private enforcement decisions.

## 1. Reconstruct a diagnostic from three artifacts

The 176 lines of `en_us.cfg` contain 147 assignment lines across sections. Counting by namespace yields **11 bug-report**, **18 game-error**, **17 launcher**, **94 launcher-error** and **7 setup-error** assignments. The English success message corresponding to `launcher_error.success_loaded` is also printed by the bootstrapper's status 301 in the dated launch log. Static lookup in the derived runtime includes the corresponding key. The byte identity of the loaded module was not recorded, so this ties a message and key across sources without assigning the historical call to the exact derivative.

```mermaid
flowchart LR
    K["Diagnostic key in derived runtime"] -->|"key namespace plus name"| C["English localisation entry"]
    C -->|"same success text"| L["Launch result 301"]
    L -->|"same recorded run"| W["Window visibility and process exit"]
    L -. "different state owner" .-> M["Multiplayer session or enforcement"]
```

The archive includes both successful launch output and successful setup output. In the dated log status 301 belongs to the launcher and is accompanied by a success label. The HTTP status is 200 and appears separately. Setup operation 1 represents an install label in a different log. Numeric values need the producer and event type to have meaning. [English UI resource](../../samples/03_Game_EasyAntiCheat_Folder/Localization/en_us.cfg) · [Fortnite launch log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log) · [Setup log](../../samples/01_Service_and_Driver/service.log) · [Runtime DLL analysis](05_User_Mode_Runtime.md).

## 2. What an integrity claim must identify

| Layer | Object | Fresh binary or local evidence | Decision owner established here |
| --- | --- | --- | --- |
| On-disk delivery | Cached `.eac` | SHA-1 agrees with sidecar. Raw bytes and length are inventoried. | Match to the local sidecar is independently reproducible. Authenticity verification remains open. |
| Title bundle | X.509 certificate | `base.cer` parsed as RSA certificate for `prod-fn`, with Epic Anti-Cheat Integrity intermediate named as issuer. | The file records subject and issuer fields. The consumer and chain decision remain open. |
| Kernel image | Original and transformed driver | Original and derivative retain equal certificate table data despite changed image bytes. Original checksum agrees; derivative recomputation differs. | The PE comparison establishes mutation. Windows driver load/verification results remain open. |
| Public SDK session | SDK API and game transport | Public exports land within code and have exception metadata. Representative wrappers branch on interface inputs and transfer into implementation. | Epic's integration contract assigns game callbacks and message carriage. The exact Fortnite call history remains open. |
| Platform eligibility | Secure Boot, TPM, IOMMU | Local TBS code references and bundled errors. Epic explicitly publishes tournament requirement scope. | Public policy names feature requirements. The local verifier and its verdict remain open. |

```mermaid
flowchart TD
    A["Integrity proposition"] --> B["Identify the protected object and build"]
    B --> C["Identify the data and component doing the check"]
    C --> D{"Decision evidence available?"}
    D -->|"dated local outcome"| E["Attribute the result to the reported layer"]
    D -->|"public policy only"| F["Attribute the requirement to its documented scope"]
    D -->|"static metadata or code reference"| G["Record structure or capability"]
    E --> H["Keep any broader enforcement claim separate"]
    F --> H
    G --> H
```

## 3. Cross-check the historical mechanism categories

| Category in the historical chapters | This pass can establish | Where to inspect the evidence |
| --- | --- | --- |
| Process, memory and thread behavior | A native driver exists. The runtime derivative has mapped-view and process status/handle code references. These references are insufficient to map scan workers or protected regions to game actions. | [Kernel integration](03_Kernel_Integration.md) and [runtime DLL](05_User_Mode_Runtime.md) |
| Filesystem and registry | One Filter Manager symbol is in the original import table. Driver and service integration are separate architectural boundaries. A sole static import cannot confirm active filter registration or registry enforcement. | [Driver image](02_Driver_Image_and_Derivative.md) and [Windows boundaries](01_Boot_Service_and_Windows_Boundaries.md) |
| Hardware and input | TBS API edges plus independently documented tournament protections. The archive does not link input activity, peripheral identity or a hardware probe to a match verdict. | [Hardware and attestation](04_Hardware_Platform_and_Attestation.md) |
| Rules and reporting | The title package, cache and local launch/setup diagnostics are fingerprinted. Private frame layouts, telemetry profiles, rule inventories and worker cadences in the older chapter have no corresponding trace or attributed message sample in this collection. | [Inventory](00_Sample_Inventory_and_Lineage.md), [SDK ABI](05a_EOS_SDK_DLL.md) and [research limitations](../15-research-limitations/README.md) |

The main distinction for follow-on research is between a **static code reference**, a **producer-reported event**, and an **independently observed decision**. Preserve the sample identity for the first, the source and session for the second, and the state owner and evidence for the third.
