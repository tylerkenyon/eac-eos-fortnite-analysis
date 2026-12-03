# Evidence register

The register covers claims made in the current reference. IDs remain stable as evidence changes. Use the [methodology](../01-research-methodology/README.md) for confidence rules and the [baseline SHA-256 manifest](../13-artifact-analysis/baseline-sha256.tsv) for local byte identity. A verified claim may be a statement about a log or file without implying the behavior it describes was independently observed.

| ID | Claim area | Confidence |
| --- | --- | --- |
| [E01](#e01) | Fortnite title settings | Corroborated |
| [E02](#e02) | Bootstrapper configuration and session | Verified |
| [E03](#e03) | Cached payload and metadata | Corroborated |
| [E04](#e04) | Setup actions | Verified |
| [E05](#e05) | Kernel driver metadata | Verified |
| [E06](#e06) | Service, backup and setup metadata | Verified |
| [E07](#e07) | SDK export surface | Corroborated |
| [E08](#e08) | Derived runtime PE identity | Verified |
| [E09](#e09) | Patched driver lineage | Verified |
| [E10](#e10) | Title certificate | Verified |
| [E11](#e11) | Transport and enforcement policy | Unknown |
| [E12](#e12) | Historical extracted strings | Verified |
| [E13](#e13) | Local privilege boundary | Inferred |
| [E14](#e14) | Package trust role | Hypothetical |
| [E15](#e15) | Fortnite tournament eligibility | Verified |
| [E16](#e16) | Player-visible boot and attestation validation | Verified |
| [E17](#e17) | Runtime service and mapping code | Verified |
| [E18](#e18) | Runtime diagnostic correlation | Corroborated |
| [E19](#e19) | SDK public entry and wrapper control flow | Verified |
| [E20](#e20) | Driver derivative mutation and checksum | Verified |
| [E21](#e21) | x86 service and TPM import references | Verified |
| [E22](#e22) | Archive member identity | Verified |
| [E23](#e23) | Driver cookie helper and body handoff | Verified |
| [E24](#e24) | Local object coordination and public SDK message entry | Verified |
| [E25](#e25) | Launcher and setup format attribution | Corroborated |
| [E26](#e26) | Security-related diagnostic code references | Verified |
| [E27](#e27) | Permanent-ban diagnostic and sanction boundary | Verified |

## E01

**Fortnite title settings**

- **Category** — Configuration.
- **Component and build** — Fortnite `prod-fn`, sandbox `fn`.
- **Confidence** — Corroborated.
- **Claim** — `Settings.json` and `DefaultSettings.json` encode the same fields and values, including string-valued launch flags. The launcher log records the title, executable, product, sandbox and deployment from the active settings.
- **Source and corroboration** — [Active settings](../../samples/03_Game_EasyAntiCheat_Folder/Settings.json), [defaults](../../samples/03_Game_EasyAntiCheat_Folder/DefaultSettings.json), [launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log).
- **Limits** — The log does not establish activation of the fallback file or all flag semantics.
- **Related documentation** — [Fortnite integration](../11-fortnite-integration/README.md).

## E02

**Bootstrapper configuration and session**

- **Category** — Lifecycle.
- **Component and build** — Fortnite `prod-fn`, 2026-11-18 UTC, loader 2.0.0 x86-64.
- **Confidence** — Verified.
- **Claim** — The INI selects `FortniteLauncher.exe`. Separately, the launcher log reports configuration load, module CDN contact, HTTP 200, status 301 with an in-game load-success message, a visible game window and eventual exit 0.
- **Source and corroboration** — [Launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log), [bootstrapper INI](../../samples/02_Game_Launchers_and_SDK/FortniteBootstrapper.ini).
- **Limits** — The source records a success message, not an independent kernel-mode observation. The INI and EAC log establish different portions of the launch context.
- **Related documentation** — [Lifecycle](../10-component-lifecycle/README.md).

## E03

**Cached payload and metadata**

- **Category** — Distribution and artifact identity.
- **Component and build** — Fortnite `prod-fn` local cache, component version unknown.
- **Confidence** — Corroborated.
- **Claim** — The 32,524,216-byte payload matches the sidecar SHA-1 exactly. The launcher log reports the same byte count for the acquisition. The sidecar contains SHA-1 and ETag fields.
- **Source and corroboration** — [Cache inventory](../13-artifact-analysis/README.md), [sidecar](../../samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac.metadata), [launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log).
- **Limits** — The log has no payload digest. Size alone cannot establish byte-for-byte identity with the historical download. The SHA-1 is a sidecar consistency check.
- **Related documentation** — [Fortnite integration](../11-fortnite-integration/README.md).

## E04

**Setup actions**

- **Category** — Lifecycle and logging.
- **Component and build** — Setup log, component version and absolute date unknown.
- **Confidence** — Verified.
- **Claim** — The setup log reports a successful `install prod-fn` and separate `verify-and-install` operations for another identifier. It records administrative state and operation outcomes.
- **Source and corroboration** — [Setup log](../../samples/01_Service_and_Driver/service.log).
- **Limits** — Time-of-day entries lack calendar dates. No cross-log session key binds these operations to the dated Fortnite launch.
- **Related documentation** — [Lifecycle](../10-component-lifecycle/README.md).

## E05

**Kernel driver metadata**

- **Category** — PE and Windows boundary.
- **Component and build** — `EasyAntiCheat_EOS.sys` 3.2.0.0, SHA-256 prefix `70b07d9fb1e9d8a1`.
- **Confidence** — Verified.
- **Claim** — The observed AMD64 native-subsystem image has one static import, `FLTMGR.SYS!FltRegisterFilter`, and a nonzero PE certificate-table field.
- **Source and corroboration** — [Baseline manifest](../13-artifact-analysis/baseline-sha256.tsv), [PE observations](../13-artifact-analysis/pe-observations.md).
- **Limits** — A loader-visible dependency cannot establish filter registration, callback scope, load status or signature validity.
- **Related documentation** — [Kernel driver](../03-kernel-components/README.md).

## E06

**Service, backup and setup metadata**

- **Category** — PE and Windows dependencies.
- **Component and build** — Service 1.5.9.0, backup 1.5.8.0, setup 1.5.3.0.
- **Confidence** — Verified.
- **Claim** — The three distinct x86 PE images expose the same ordinary imported-library counts, including Windows service and security support libraries, and use the same CodeView PDB basename. The current service image declares five TBS imports covering context, device info, command submission and cancellation.
- **Source and corroboration** — [PE observations](../13-artifact-analysis/pe-observations.md), [baseline manifest](../13-artifact-analysis/baseline-sha256.tsv).
- **Limits** — Imports do not establish that a command was submitted, that it was an attestation command or that an output was sent to any remote service. The `.bak` filename does not establish who created it.
- **Related documentation** — [User-mode components](../04-user-mode-components/README.md).

## E07

**SDK export surface**

- **Category** — Public interface.
- **Component and build** — `EOSSDK-Win64-Shipping.dll` 1.20.4310.0.
- **Confidence** — Corroborated.
- **Claim** — The local DLL has 1,086 named exports. There are 27 `EOS_AntiCheatClient_*` names, 28 `EOS_AntiCheatServer_*` names and two `EOS_Platform_GetAntiCheat*` interface accessors. Epic documents the two public interface roles.
- **Source and corroboration** — [PE observations](../13-artifact-analysis/pe-observations.md), [Epic Anti-Cheat interface overview](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces).
- **Limits** — An exported function confirms a binary entry point. Title-specific calls and active network topology require title evidence.
- **Related documentation** — [EOS SDK](../05-eos-sdk/README.md).

## E08

**Derived runtime PE identity**

- **Category** — Artifact lineage.
- **Component and build** — Derived runtime, no fixed file version.
- **Confidence** — Verified.
- **Claim** — The `.decrypted.bin` and `.unpacked.dll` match by SHA-256 and length. Their shared AMD64 PE has five named exports and a COFF timestamp field of 2026-11-11 09:13:53 UTC.
- **Source and corroboration** — [Baseline manifest](../13-artifact-analysis/baseline-sha256.tsv), [PE observations](../13-artifact-analysis/pe-observations.md).
- **Limits** — These are duplicate bytes and count as one source for behavior. The outer cached `.eac` has a different hash. The PE timestamp is not a cache download time.
- **Related documentation** — [Artifact analysis](../13-artifact-analysis/README.md).

## E09

**Patched driver lineage**

- **Category** — Artifact lineage.
- **Component and build** — Driver 3.2.0.0 source family, derived listing/image.
- **Confidence** — Verified.
- **Claim** — The listing header describes patched branches. The derived driver image differs in SHA-256 from the apparent source and retains the same fixed version and COFF fields.
- **Source and corroboration** — [Assembly listing](../../samples/Unpacked_EAC/EasyAntiCheat_EOS.deobf.asm), [baseline manifest](../13-artifact-analysis/baseline-sha256.tsv), [PE observations](../13-artifact-analysis/pe-observations.md).
- **Limits** — Listing patch counts are author-reported. A transformed output and its source are dependent evidence. Retained certificate-table bytes do not validate a patched image.
- **Related documentation** — [Artifact analysis](../13-artifact-analysis/README.md).

## E10

**Title certificate**

- **Category** — Cryptographic material.
- **Component and build** — Fortnite `prod-fn` settings bundle, consuming version unknown.
- **Confidence** — Verified.
- **Claim** — `base.cer` parses as X.509. Subject is `CN=prod-fn`, the issuer names an Epic Anti-Cheat Integrity intermediate, the public key is RSA and the certificate signature algorithm is SHA-256 with RSA.
- **Source and corroboration** — [Title certificate](../../samples/03_Game_EasyAntiCheat_Folder/Certificates/base.cer), [active settings](../../samples/03_Game_EasyAntiCheat_Folder/Settings.json).
- **Limits** — Parsing records what the certificate declares. Trust-chain validation, consumer binding and signed-object coverage remain unverified.
- **Related documentation** — [Cryptographic architecture](../09-cryptographic-architecture/README.md).

## E11

**Transport and enforcement policy**

- **Category** — Security behaviour.
- **Component and build** — Fortnite `prod-fn`, internal session/build policy unknown.
- **Confidence** — Unknown.
- **Claim** — The dated log establishes a named distribution endpoint and status. Epic describes game-managed carriage of opaque anti-cheat messages separately. The corpus does not establish Fortnite's private session framing, active detector coverage or enforcement decisions.
- **Source and corroboration** — [Launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log), [Epic Using Anti-Cheat](https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/using-anti-cheat).
- **Limits** — Local launch reports, strings and API availability cannot establish backend behavior.
- **Related documentation** — [Communication](../08-communication-architecture/README.md), [limitations](../15-research-limitations/README.md).

## E12

**Historical extracted strings**

- **Category** — Derived observations.
- **Component and build** — Unpacked runtime attribution per original notes.
- **Confidence** — Verified.
- **Claim** — The workspace contains a text extraction and the attributed derived PE. They provide candidate vocabulary for static analysis.
- **Source and corroboration** — [Strings output](../../scripts/output/unpacked_dll_strings.txt), [historical chapter](../05_Usermode_Agent_EOS_and_Protocol.md).
- **Limits** — The text file has no embedded parent digest or offsets per line. A string hit does not establish a call site, cipher negotiation or telemetry delivery.
- **Related documentation** — [Methodology](../01-research-methodology/README.md).

## E13

**Local privilege boundary**

- **Category** — System architecture.
- **Component and build** — Local Windows capture, driver 3.2.0.0 and service 1.5.9.0.
- **Confidence** — Inferred.
- **Claim** — The x86 service and AMD64 native driver are consistent with a Windows user/kernel component split. The launcher log separately supports a game launch and runtime acquisition boundary.
- **Source and corroboration** — [PE observations](../13-artifact-analysis/pe-observations.md), [launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log).
- **Limits** — No installation manifest or trace binds all components into a single observed running graph. Exact IPC ownership and authorization remain open.
- **Related documentation** — [Architecture](../02-system-architecture/README.md).

## E14

**Package trust role**

- **Category** — Research question.
- **Component and build** — Fortnite settings and cached runtime bundle.
- **Confidence** — Hypothetical.
- **Claim** — The product-named certificate may participate in title-bound package trust. Its subject and placement motivate the question.
- **Source and corroboration** — [Title certificate](../../samples/03_Game_EasyAntiCheat_Folder/Certificates/base.cer), [active settings](../../samples/03_Game_EasyAntiCheat_Folder/Settings.json), [cache sidecar](../../samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac.metadata).
- **Limits** — No signed package in validated form, trusted chain or manufacturer documentation establishing that relationship was verified.
- **Related documentation** — [Cryptographic architecture](../09-cryptographic-architecture/README.md).

## E15

**Fortnite tournament eligibility**

- **Category** — Public product policy and platform integrity.
- **Component and build** — Fortnite PC tournaments. Specific EAC component build unstated.
- **Confidence** — Verified as a dated first-party policy statement.
- **Claim** — Epic expanded PC tournament eligibility rules to require Secure Boot, TPM and IOMMU from 2026-02-19. The announcement separately identifies EAC kernel-level protection in Fortnite.
- **Source and corroboration** — [Epic February 2026 announcement](https://www.fortnite.com/competitive/rules-guidelines/rules-library/new-fortnite-anti-cheat-pc-requirements-and-latest-legal-action?region=NAC). [Epic February 2025 policy](https://www.epicgames.com/help/c-34254770/c-45529661/a17911497) describes the earlier, narrower Windows scope.
- **Limits** — These pages describe eligibility and protection at the product level. The policy for the mode in the local launcher log remains unidentified.
- **Related documentation** — [Fortnite integration](../11-fortnite-integration/README.md) and [platform integrity](../06-security-mechanisms/platform-integrity/README.md).

## E16

**Player-visible boot and attestation validation**

- **Category** — Publicly documented validation outcomes.
- **Component and build** — Fortnite tournament support, component build unstated.
- **Confidence** — Verified as a first-party description of player-visible outcomes.
- **Claim** — Epic support describes EAC tournament match removal for attestation or boot validation errors involving measured boot log evidence and PCR mismatches.
- **Source and corroboration** — [Epic boot-validation support](https://www.epicgames.com/help/c-34254770/c-38015632/a17540496). The tournament requirements provide supporting product context.
- **Limits** — The support material does not identify the verifier, submitted data or executing EAC component.
- **Related documentation** — [Platform integrity](../06-security-mechanisms/platform-integrity/README.md) and [TPM attestation](../07-hardware-architecture/tpm-attestation.md).

## E17

**Runtime service and mapping code**

- **Category** — Static native code and resource lifecycle.
- **Component and build** — Derived runtime SHA-256 prefix `c88e0df5cbc8ce30`.
- **Confidence** — Verified.
- **Claim** — Decoded code checks service, process and event API outcomes. A guarded mapping sequence passes the returned mapping handle to the view API. A separate release sequence unmaps and closes resources from corresponding state fields.
- **Source and corroboration** — [Runtime DLL disassembly](../chapters/05_User_Mode_Runtime.md), parsed imports and x64 exception ranges.
- **Limits** — Reference and argument relationships establish local code behavior. Session reachability, mapping contents and peer identity remain unresolved.
- **Related documentation** — [Setup and Windows boundaries](../chapters/01_Boot_Service_and_Windows_Boundaries.md).

## E18

**Runtime diagnostic correlation**

- **Category** — Native diagnostic reference, resource lookup and launch record.
- **Component and build** — Derived runtime, Fortnite English locale and 2026-11-18 bootstrapper 2.0.0.
- **Confidence** — Corroborated.
- **Claim** — The derived DLL supplies the load-success key to a call. The English bundle resolves it to the success text printed with bootstrapper result 301.
- **Source and corroboration** — [Diagnostic case study](../chapters/05_User_Mode_Runtime.md#6-diagnostic-selection-localization-and-reported-status), [English localisation](../../samples/03_Game_EasyAntiCheat_Folder/Localization/en_us.cfg), [launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log).
- **Limits** — The log does not record a loaded-module digest or resolve the downstream call destination.
- **Related documentation** — [Diagnostics and integrity](../chapters/06_Diagnostics_Integrity_and_Confidence.md).

## E19

**SDK public entry and wrapper control flow**

- **Category** — Public ABI and bounded native disassembly.
- **Component and build** — EOSSDK 1.20.4310.0, SHA-256 prefix `9c9c7ef7e6cf0006`.
- **Confidence** — Verified.
- **Claim** — All 57 anti-cheat-related export entries are non-forwarded and match x64 runtime-function starts. Four public session APIs share the measured two-check and indirect-dispatch wrapper shape.
- **Source and corroboration** — [SDK disassembly](../chapters/05a_EOS_SDK_DLL.md), parsed export and exception tables.
- **Limits** — The wrappers do not identify Fortnite call history or private semantics behind indirect destinations.
- **Related documentation** — [SDK interface overview](../05-eos-sdk/README.md).

## E20

**Driver derivative mutation and checksum**

- **Category** — Original-to-derived byte comparison.
- **Component and build** — Driver 3.2.0.0 and local transformed copy.
- **Confidence** — Verified.
- **Claim** — All 123,165 changed bytes are in one executable section. The 5,545 exception records and encoded certificate table are unchanged. The derivative's recomputed PE checksum differs from the retained header checksum.
- **Source and corroboration** — [Driver image comparison](../chapters/02_Driver_Image_and_Derivative.md), SHA-256 baseline and PE tables.
- **Limits** — Retained certificate data and PE checksums do not establish signature trust or behavior after transformation.
- **Related documentation** — [Kernel integration](../chapters/03_Kernel_Integration.md).

## E21

**x86 service and TPM import references**

- **Category** — Encoded Windows interface reference candidates.
- **Component and build** — Service 1.5.9.0, backup 1.5.8.0 and setup 1.5.3.0.
- **Confidence** — Verified.
- **Claim** — The three images share an identical set of 245 ordinary import symbols and repeat SCM call patterns. Five TPM import thunks each have a relative-call candidate, with two for context close.
- **Source and corroboration** — [Boot and service](../chapters/01_Boot_Service_and_Windows_Boundaries.md), [hardware and attestation](../chapters/04_Hardware_Platform_and_Attestation.md), [PE measurement](../chapters/pe-measurements.json).
- **Limits** — Static counts do not prove exhaustive call-site recovery or show a TPM command, executed branch or attestation result.
- **Related documentation** — [Fortnite platform integrity](../06-security-mechanisms/platform-integrity/README.md).

## E22

**Archive member identity**

- **Category** — Artifact copy and lineage.
- **Component and build** — Four archived driver and runtime derivative files.
- **Confidence** — Verified.
- **Claim** — Each streamed member from the local `Unpacked_EAC.7z` has the same SHA-256 as its unpacked workspace counterpart.
- **Source and corroboration** — [Archive comparison](../chapters/00_Sample_Inventory_and_Lineage.md), [baseline manifest](../13-artifact-analysis/baseline-sha256.tsv).
- **Limits** — The copies share analysis provenance and establish byte identity.
- **Related documentation** — [Artifact analysis](../13-artifact-analysis/README.md).

## E23

**Driver cookie helper and body handoff**

- **Category** — Driver startup and ABI.
- **Component and build** — Original driver 3.2.0.0.
- **Confidence** — Verified.
- **Claim** — The first entry call references the PE load-config security cookie. The second reaches a jump-only handoff into the large unnamed executable section. Four bounded startup windows match the derivative across 128 bytes.
- **Sources and related documentation** — [Driver startup](../chapters/03a_Driver_Startup_Flow.md), original PE, unwind and load-config directories.
- **Limits** — This proves native startup structure. The captured session does not identify the downstream return status or the active callback set.

## E24

**Local object coordination and public SDK message entry**

- **Category** — Static communication boundaries.
- **Component and build** — Derived runtime and EOS SDK 1.20.4310.0.
- **Confidence** — Verified.
- **Claim** — The runtime has guarded mapping, signal, wait and release fragments. Fifteen SDK message wrappers each include argument rejection and one accepted-path indirect dispatch.
- **Sources and related documentation** — [Communication flows](../chapters/05b_Communication_Flows.md), parsed imports and decoded x64 code.
- **Limits** — The local peer, device relationship, complete private message contract and actual game calls are unresolved.

## E25

**Launcher and setup format attribution**

- **Category** — Code references and recorded diagnostics.
- **Component and build** — Protected launcher 2.0.0.0, three service/setup builds and retained logs.
- **Confidence** — Corroborated.
- **Claim** — Exact formats in the sampled executables are referenced from decoded code and match the logged messages. Two setup directory errors occur in operations that subsequently report success.
- **Sources and related documentation** — [Logging analysis](../chapters/06a_Logging_and_Reporting.md), [launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log), [setup log](../../samples/01_Service_and_Driver/service.log).
- **Limits** — There is no loaded binary digest in either log. Record domains and log severity do not establish enforcement.

## E26

**Security-related diagnostic code references**

- **Category** — Runtime diagnostic output surfaces.
- **Component and build** — Derived runtime SHA-256 prefix `c88e0df5cbc8ce30`.
- **Confidence** — Verified.
- **Claim** — Decoded code references keys corresponding to generic violation, forbidden tool, missing platform requirement and certificate validation messages. English strings render the diagnostic classes.
- **Sources and related documentation** — [Detection diagnostics](../chapters/06b_Detection_Enforcement_and_Bans.md#1-detection-related-diagnostics-proven-by-code-reference) and [English localisation](../../samples/03_Game_EasyAntiCheat_Folder/Localization/en_us.cfg).
- **Limits** — Key use does not attribute the triggering predicate, registration or a dated event to a particular component.

## E27

**Permanent-ban diagnostic and sanction boundary**

- **Category** — SDK code and exported account operations.
- **Component and build** — EOS SDK 1.20.4310.0.
- **Confidence** — Verified.
- **Claim** — One exact permanent-ban literal has two decoded references in separate x64 function ranges. Action notifications, behavior-report submission and sanction operations are distinct at the SDK export boundary.
- **Sources and related documentation** — [SDK enforcement analysis](../chapters/06b_Detection_Enforcement_and_Bans.md), SDK export table and decoded code.
- **Limits** — The capture contains no observed account sanction or decision record. The references do not identify a policy engine or link a detection to a ban.
