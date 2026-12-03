# 05 — User-mode runtime

The strongest code-level finding in the recovered `a.dll` is launch coordination. Native Windows call sites tie the derivative to service status and startup, a guarded mapping operation, process-exit handling, and cleanup. Direct references connect its diagnostic vocabulary to shipped English resources. The protected dispatch region and the game's use of the DLL are only partially resolved. This chapter covers the local capture and distinguishes binary control-flow fragments from the dated launcher report.

## 1. Sample lineage and build identity

| Local file | Bytes | SHA-256 prefix | Interpretation |
| --- | ---: | --- | --- |
| `easyanticheat_x64.eac` | 32,524,216 | `127dbd7ffcbe0eb35` | Cached outer payload. Its first two bytes differ from `MZ` and its SHA-1 agrees with the sidecar. |
| `easyanticheat_x64.decrypted.bin` | 32,524,216 | `c88e0df5cbc8ce30` | Locally recovered PE derivative. |
| `easyanticheat_x64.unpacked.dll` | 32,524,216 | `c88e0df5cbc8ce30` | Hash-identical copy of the preceding PE. All code measurements below use this copy. |

The derivative is an AMD64 PE32+ DLL. Its export directory names it `a.dll`, its COFF field decodes to 2026-11-11 09:13:53 UTC, and there is no PE resource directory or fixed file-version resource. The dated 2026-11-18 launcher report names bootstrapper 2.0.0 and reports the same transfer size as the cache. It records no body digest or loaded-DLL digest. The sidecar identifies the local outer payload, while the equal derivative digests identify one reconstructed image represented by two files. [Artifact manifest](../13-artifact-analysis/baseline-sha256.tsv) · [Cache sidecar](../../samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac.metadata) · [Launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log)

```mermaid
flowchart LR
    LOG["Dated launcher report<br/>32,524,216-byte download"]
    SIDE["Cache sidecar<br/>expected SHA-1"] -->|"digest verified locally"| OUT["Cached outer payload"]
    LOG -. "size agrees" .-> OUT
    OUT -. "historical reconstruction lineage" .-> BIN["Recovered PE<br/>decrypted.bin"]
    BIN ==>|"full SHA-256 and length agree"| DLL["Recovered PE<br/>unpacked.dll"]
```

## 2. Image layout and loader records

I measured Shannon entropy over each section's raw bytes, including alignment padding. Permissions are the PE section flags. RVA refers to a position in the mapped image. Raw offsets and lengths refer to the sampled file.

| Section | RVA | Virtual bytes | Raw offset | Raw bytes | PE permissions | Raw entropy |
| --- | ---: | ---: | ---: | ---: | :---: | ---: |
| `.text` | `0x1000` | `0xE608A` | `0x400` | `0xE6200` | R-X | 6.7705 |
| `.rdata` | `0xE8000` | `0x1856C` | `0xE6600` | `0x18600` | R-- | 6.3907 |
| `.data` | `0x101000` | `0x1D91070` | `0xFEC00` | `0x1D4DC00` | RW- | 7.9967 |
| `.pdata` | `0x1E93000` | `0x24F0` | `0x1E4C800` | `0x2600` | R-- | 5.3130 |
| `_RDATA` | `0x1E96000` | `0x1F4` | `0x1E4EE00` | `0x200` | R-- | 4.1964 |
| `.reloc` | `0x1E97000` | `0x16B0` | `0x1E4F000` | `0x1800` | R-- | 5.3740 |
| Unnamed seventh section | `0x1E99000` | `0xB2000` | `0x1E50800` | `0xB1600` | R-X | 6.6639 |

The 29.30 MiB raw `.data` section accounts for 94.47% of the file. Its byte distribution is close to the eight-bit entropy ceiling. The measurement cannot distinguish ciphertext, compressed content or structured data with a nearly uniform distribution. The image declares high-entropy address-space layout support, relocatability and DEP compatibility. The 14 base-relocation blocks contain 2,843 `DIR64` records and five padding records. The AMD64 exception directory contains 688 twelve-byte runtime-function records, useful as starting points for bounded native disassembly. The count describes table records and does not enumerate every routine.

The nonzero PE directories are export, import, exception, security, base relocations, debug and IAT. The debug directory points to an `RSDS` record with a zero GUID, age 1 and an empty PDB path. At the end of the file, a 10,680-byte `WIN_CERTIFICATE` record declares type PKCS signed data. Its embedded certificate subjects include Epic Games Inc. and a DigiCert signing intermediate. These are observations about file structure and certificate material. The file's authenticated digest and its Windows trust result were outside this static measurement. [Microsoft PE specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

```mermaid
flowchart TD
    H["PE32+ headers"] --> M["Mapped image regions"]
    M --> X["Executable .text and unnamed section"]
    M --> D["Writable .data<br/>94.47% of file bytes"]
    H --> EA["Exception directory<br/>688 AMD64 records"]
    H --> RI["Base relocation directory<br/>14 blocks"]
    H --> SC["Certificate table<br/>file offset at end of image file"]
```

## 3. PE entry and export dispatch

The export directory contains five named address-table entries at ordinals 1–5, without PE forwarders. The PE entry point and all five exports begin in `.text`. Following each initial machine instruction gives the structure below. The PE entry and four exported entry points branch to five distinct first destinations within the unnamed executable section. The `.pdata` table has no record covering those entry RVAs. These facts establish a split between the public entry addresses and where initial dispatch goes. The first transfer gives insufficient evidence for prototypes, initialization contracts or an ultimate handler.

```mermaid
flowchart LR
    P["PE entry point"] -->|"direct jump"| N
    A["Exports a / b / c / e"] -->|"four distinct direct-jump destinations"| N["Unnamed executable region"]
    D["Export d"] --> R["Immediate return in the local derivative"]
    N -. "callee roles unresolved" .-> F["Later execution"]
```

The historical chapter assigns a native pre-flight role to `d`. The bytes addressed by the export table in this derivative decode to a return at entry. That conflicts with the claim about this file's entry instructions. The cache's actual in-process image, any later modifications to its image, and the call site's behavior have no paired runtime capture here. [Historical user-mode chapter](../05_Usermode_Agent_EOS_and_Protocol.md) · [Local recovered image](../../samples/Unpacked_EAC/easyanticheat_x64.unpacked.dll)

## 4. Windows service control and process lifecycle

The ordinary import directory declares 24 `KERNEL32.dll` functions and seven `ADVAPI32.dll` functions. The latter cover SCM open, service open, status/configuration query, start, control and handle closure. To establish use in code, I disassembled executable ranges named in the exception table and resolved RIP-relative indirect calls against the PE's IAT. I then checked argument flow and result-dependent branches for the selected cases. The windows below identify function-table ranges, with half-open RVA bounds.

| Static evidence window | Code observation | Scope |
| --- | --- | --- |
| `0x933CE–0x977DD` | Tests the returned SCM and service handles. Passes a service handle and a buffer to `QueryServiceStatus`. Reads the field consistent with `SERVICE_STATUS.dwCurrentState`, then closes that handle and tests the query result. Also contains a second status query. | Establishes a service-state handling path. Which service name and which branch ran in the historical session stay open. |
| `0x933CE–0x977DD` | Tests the result of `StartServiceW`. One zero-result fall-through calls `GetLastError`. The same function range contains a tested configuration query. | Demonstrates explicit escalation of an API failure into Windows error handling. The exact reachable cases depend on the caller and service state. |
| `0x933CE–0x977DD` | A contiguous path calls `WaitForSingleObject`, passes an output pointer to `GetExitCodeProcess`, closes the same process handle supplied to the latter call, then tests the collected exit code. | Shows wait and exit bookkeeping. The process identity requires tracing the earlier handle origin. |
| `0x8AF7E–0x8B068` | Opens SCM and service handles, calls `ControlService`, releases the two handles, and returns on the analysed branch. | Shows a service-control path with cleanup. The private call graph linking this path to the launch and exit log is unresolved. |

The same launch sequence can report a CDN status, an anti-cheat loader outcome and a process exit. The static runtime separates service API results from process exit retrieval. These observations support keeping all three status domains distinct when reading the logs. [Dated launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log) · [Microsoft `QueryServiceStatus`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatus) · [Microsoft `SERVICE_STATUS`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_status)

```mermaid
flowchart TD
    S["Open SCM handle"] --> T{"Handle present?"}
    T -->|"yes"| U["Open service handle"]
    T -->|"no"| E["Read Windows last error"]
    U --> Q{"Handle present?"}
    Q -->|"yes"| V["Query service status into a buffer"]
    Q -->|"no"| A["Alternate path"]
    V --> W["Read status field and close handle"]
    W --> B["Branch on API result and service state"]
    B -. "same routine, separate observed branch" .-> C["Submit service start request"]
    C --> D{"StartServiceW returned success?"}
    D -->|"zero result"| E
    D -->|"nonzero result"| F["Continue at success branch"]
```

The solid edges show adjacent calls or result branches in the selected static fragments. The dotted edge places start handling in the same function range. It omits intermediate predicates and does not assert this order for every launch.

```mermaid
flowchart LR
    A["Wait on handle"] --> B["Get process exit code"] --> C["Close process handle"] --> D{"Retrieved exit code is zero?"}
    D -->|"yes"| E["Separate static branch"]
    D -->|"no"| F["Continue exit handling"]
```

## 5. Mapping, signalling and associated cleanup

In `0x977DE–0x9C5C8`, calls to open Windows event handles share a function-table range with a guarded mapping sequence and a later signal-and-wait sequence. The mapping result from `OpenFileMappingW` is saved and checked for null. On the fall-through path the returned handle becomes the first argument to `MapViewOfFile`. The view address is saved in the adjacent state field and checked. Separately, `SetEvent` has an explicit failure branch. Its success fall-through waits on another handle source and checks the wait return value. This establishes use of a mapped view and event synchronization in user-mode code.

The `0x8AC70–0x8AF7E` window tests each of four adjacent state fields, releases each present resource, and clears the field after the release call. The middle pair correspond to the saved view address and mapping handle positions. Their release actions call `UnmapViewOfFile` and `CloseHandle`, respectively. The two other fields release handles with `CloseHandle`. This is static evidence of a paired resource lifecycle. It leaves mapping ownership, peer identity, data contents, and cross-process execution order open. [Microsoft file mapping](https://learn.microsoft.com/en-us/windows/win32/memory/file-mapping) · [Microsoft event objects](https://learn.microsoft.com/en-us/windows/win32/sync/event-objects)

```mermaid
flowchart TD
    O["Open mapping handle"] --> A{"Handle present?"}
    A -->|"yes"| M["Pass same handle to MapViewOfFile"]
    A -->|"no"| E["Failure branch"]
    M --> V{"Mapped address present?"}
    V -->|"yes"| R["Continue with saved view"]
    V -->|"no"| F["Separate failure branch"]
    R -. "matching state fields in a separate routine" .-> C["Check and release saved resources"]
    C --> U["Unmap view when present"] --> H["Close mapping handle when present"]
    H --> H2["Clear released fields"]
```

## 6. Diagnostic selection, localization and reported status

Searching `.rdata` for null-terminated ASCII identifiers matching `launcher_error.` or `game_error.` yielded 48 distinct keys, 45 launcher and three game. Across exception-bounded executable ranges, 74 decoded RIP-relative address references point to the starts of these strings. They occupy five function ranges. English localization has 46 exact namespace/key matches. For ordinary diagnostics the matched vocabulary covers memory or disk exhaustion, unavailable or incompatible service state, service update timeout, and application start or exit errors. Direct references establish that the bytes are used as code operands. They do not independently identify the predicate producing any diagnostic.

One corroborating example links three independent artifact types. At `0x76B95`, native code uses `LEA` to put the address of `launcher_error.success_loaded` into the fourth integer argument register just before an indirect call. The English localization entry renders that key into the exact success text present in the dated launcher result at status 301. The match makes the runtime and launcher diagnostic vocabulary traceable. The indirect destination and the identity of the module invoked in that logged session were not independently measured. [English localization](../../samples/03_Game_EasyAntiCheat_Folder/Localization/en_us.cfg) · [Dated launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log)

```mermaid
flowchart LR
    C["Static code operand"] -->|"RIP-relative reference"| K["launcher_error.success_loaded"]
    K -->|"exact namespace/key match"| L["Bundled English text"]
    L -->|"exact text agreement"| G["Launcher log result 301"]
    G -. "recorded outcome" .-> V["Game window later appears"]
```

Six hyphenated `TLS-ECDHE-RSA-WITH-AES-` prefix occurrences in `.rdata` establish vocabulary in this derivative. A byte string, PE import list or presence of mapped views cannot establish negotiated cipher suites, an encrypted local packet format, an independent manually mapped image, or active match telemetry. The [SDK DLL chapter](05a_EOS_SDK_DLL.md) covers the separate public game integration boundary.

## 7. Reproduction and limits

1. Check both derivative files and the original cache against the full SHA-256 manifest. Repeat the cache SHA-1 against the sidecar.
2. Decode PE sections and directories with pefile 2024.8.26. Use `SizeOfRawData` bytes at `PointerToRawData` for section entropy, and use a file offset for the Security Directory. Verify the first instructions directly at the AddressOfEntryPoint and five export RVAs with Capstone 5.0.7 in AMD64 mode.
3. For selected native call sites, disassemble the `BeginAddress` to `EndAddress` spans from the AMD64 exception directory. Resolve `RIP + instruction length + displacement` using the instruction's virtual address as the initial RIP. Compare the resulting address with the IAT slot and the function scope, then check argument flow, tested return values and adjoining branches.
4. Repeat the diagnostic search over `.rdata` with ASCII class `[A-Za-z0-9_.]` and required trailing NUL. Count direct code references to each literal start and match namespace/key pairs in the shipped English resource. Treat addresses found by linear disassembly as observations to verify, since unwind records do not establish execution or exhaustive coverage.

The derivation and code review were performed over files at rest. The samples were not launched. The dated launcher log, the derivative, historical emulation claims, and the public EOS SDK contract retain separate lines of evidence.
