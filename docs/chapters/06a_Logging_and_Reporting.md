# 06a — Logging, diagnostic formatting and report surfaces

The two retained logs cover setup and protected launch. Their message formats also appear at code references in the matching binary families. The SDK exposes diagnostic and reporting interfaces of its own. Those surfaces provide three different kinds of evidence: what the binaries can emit, what the local logs actually record and what a game could submit through the SDK.

## 1. Match the dated launch log to code

The protected-launch image is `FortniteClient-Win64-Shipping_EAC_EOS.exe`, fixed version **2.0.0.0**. In that image, the six ASCII format strings below appear in `.rdata`. For each reference, the enclosing x64 exception range was decoded from its beginning. A RIP-relative address load lands at the first byte of the exact NUL-terminated string and is followed by a nearby call. RVAs are for the captured protected-launch image.

| Format or fixed message | Verified reference RVAs | Dated log correspondence | Numeric or state domain |
| --- | --- | --- | --- |
| `Log file open, %s.` | `0x4BAF3` | Line 1, UTC date and time | Session time anchor |
| `Loader component initialized.` | `0x30BEF` | Line 19 | Local loader checkpoint |
| `Launcher finished with: %u, '%s'.` | `0x64892` | Line 22, result 301 and load-success text | Bootstrapper result |
| `Downloaded %u bytes in %u ms (%.2f KB/s).` | `0x5908E` | Line 26, 32,524,216 bytes in 552 ms | Transfer counter and producer timing |
| Waiting for game process to exit | `0x6B7C5` | Line 28 | Game-process lifecycle checkpoint |
| `Terminating with: %i.` | Seven, including `0x6B3A6` | Line 29, value 0 | Process termination status reported by the bootstrapper |

The result format reference has a nearby call followed by a compare and conditional branch. The termination format is referenced from several sites, so the final line alone cannot identify which termination path ran. The current capture identifies the title and loader version, but it never prints the hash of the executable that wrote the file. The repeated format matches and version agreement attribute it to the protected-launch image family. [Launch log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log) · [PE measurements](pe-measurements.json).

```mermaid
flowchart LR
    R["Launcher .rdata format"] -->|"RIP-relative reference confirmed by decode"| C["Code prepares format and calls"]
    C -. "same wording and argument shape" .-> L["One recorded launcher message"]
    L -->|"use emitting stage"| D{"Which value domain?"}
    D -->|"network"| H["HTTP 200"]
    D -->|"bootstrapper"| B["Result 301 and descriptive text"]
    D -->|"process lifecycle"| P["Reported final status 0"]
```

The HTTP 200 record is distinct from the result 301 record. The transfer summary appears eight milliseconds after the window-visible entry. Its reported duration describes the transfer, so it should be analysed alongside the earlier request and response times. [Communication flows](05b_Communication_Flows.md) · [Boot chronology](01_Boot_Service_and_Windows_Boundaries.md).

## 2. Trace the setup log across three x86 builds

The setup executable and both service files carry the same UTF-16LE record templates. The following code references decode as pushes of the template address and a nearby call. This associates the strings with code instead of relying on text presence alone.

| Setup record template | Service 1.5.9.0 | Backup 1.5.8.0 | Setup 1.5.3.0 |
| --- | --- | --- | --- |
| `Process started, running as admin: %s.` | `0x2B080` | `0x2ACE0` | `0x21523` |
| `Argument handling done, requested action: %u.` | `0x2B2FA` | `0x2AF6C` | `0x2174D` |
| `Operation %u completed successfully.` | `0x2B4AF` | `0x2B124` | `0x21859` |

All three are plausible producers of those message formats. The retained setup log does not include an image name, version or loaded digest to distinguish them. Setup records can be correlated by the printed process ID within a local sequence, but the time-of-day values lack absolute dates. The appended file cannot be treated as one continuous session.

| Dated or undated source | Directly counted records | Observed interpretation |
| --- | --- | --- |
| Undated `service.log` | 65 records, 63 `Info` and 2 `Err!` | Four operation-1 completions, eight operation-6 completions and three operation-2 completions. Command labels associate these with install, verify-and-install and uninstall respectively. |
| Dated `anticheatlauncher.log` | 29 records, all `Info` | Settings, loader initialization, CDN contact, launch status, window and process reporting. |

Both `Err!` records occur during uninstall activity for a product other than `prod-fn`. In each case a directory deletion reports error value 2, and the **same process** logs operation 2 completed successfully shortly afterward. The file directly demonstrates a non-successful sub-operation within an overall reported success. There is no need to infer an enforcement outcome from error severity. [Setup log lines 50–61](../../samples/01_Service_and_Driver/service.log#L50-L61).

```mermaid
sequenceDiagram
    participant P as One setup process
    participant F as Directory removal step
    participant L as Setup log
    P->>L: Process start, command and operation recorded
    P->>F: Attempt directory removal
    F-->>P: Error value 2 reported
    P->>L: Err record for this step
    P->>L: Operation 2 completed successfully
```

## 3. Separate local diagnostics from game-event and behavior-report APIs

The measured **1.20.4310.0** SDK PE exports `EOS_Logging_SetCallback` and `EOS_Logging_SetLogLevel`. It also exports ten `EOS_AntiCheatServer_Log*` functions for general events, round boundaries and named player actions, `EOS_AntiCheatServer_RegisterEvent`, and the separate `EOS_Reports_SendPlayerBehaviorReport` plus its platform interface getter. The ten anti-cheat log functions and the single behavior-report function match x64 runtime-function starts in the image. These are named interfaces and executable entry points. The capture contains no game call trace showing them invoked or transport record showing a report upload.

The runtime DLL also references the literal `Send error report` in a decoded function. The English localisation puts it under `bugreport.chk_sendreport`. Its call-site register use supports a UI/report-label purpose, which is independent of whether a user consented, a report was created or bytes traversed the network. [Runtime DLL](05_User_Mode_Runtime.md) · [English localisation](../../samples/03_Game_EasyAntiCheat_Folder/Localization/en_us.cfg) · [SDK binary](05a_EOS_SDK_DLL.md).

```mermaid
flowchart TD
    A["Three sample-derived reporting surfaces"]
    A --> B["Launcher and setup diagnostics"]
    B --> B1["Two retained output files"]
    A --> C["Runtime bug-report UI text"]
    C --> C1["Decoded string use and bundled English label"]
    A --> D["Public SDK logging, event and report exports"]
    D --> D1["Executable API surface measured"]
    C1 -. "would need an observed submit outcome" .-> E["Report delivery"]
    D1 -. "would need a call and transport record" .-> E
```

### Reproduction

Read the sampled images without loading them. Match complete ASCII or UTF-16LE strings in `.rdata` and resolve code operands to the first byte of each string. For AMD64, verify the candidate instruction by decoding from its exception range. For x86, disassemble the candidate immediate push and adjacent transfer. Independently count each line's severity marker, then group setup records by PID and operation inside the visible local sequence. Treat strict wording matches as attribution evidence and keep the version/hash gap explicit. See [enforcement status](06b_Detection_Enforcement_and_Bans.md) for the corresponding result boundaries.
