# Research changelog

## 2026-12-03

- Traced the driver's two immediate startup helpers, 15 public SDK message wrappers, launcher and setup logging call sites, and SDK action and sanction surfaces. Added the sample-derived [startup](docs/chapters/03a_Driver_Startup_Flow.md), [communication](docs/chapters/05b_Communication_Flows.md), [logging](docs/chapters/06a_Logging_and_Reporting.md) and [enforcement](docs/chapters/06b_Detection_Enforcement_and_Bans.md) chapters.

- Added a second pass in the original numbered format, with direct SDK and runtime DLL disassembly, measured driver source/derivative differences, and repeated service/TPM code-reference checks. See [binary research chapters](docs/chapters/README.md).
- Added the rerunnable PE inspection script and machine-readable output. Reviewed archive member identity without adding the archive to the research deliverables.
- Added a numbered research reference organised around architecture, evidence, limitations and defensive platform concepts.
- Added master navigation, build chronology, five mechanism chapters, eight hardware and Windows chapters and a BattlEye methodology comparison.
- Fingerprinted the local baseline and registered original, derived and publicly documented evidence separately.
- Reconciled the SDK export count, cache timestamp and metadata descriptions, and scoped Windows API imports and historical detection claims to their actual supporting evidence.
- Replaced the root landing page and archived its original bytes. The seven historical chapters and their own index remain available. See the [artifact index](ARTIFACT_INDEX.md) and [research progress](RESEARCH_PROGRESS.md).
