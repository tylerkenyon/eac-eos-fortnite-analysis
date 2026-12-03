# EAC-EOS binary research chapters

The chapters follow the original 00–06 research sequence, with a separate SDK subchapter. Read [Chapter 00](00_Sample_Inventory_and_Lineage.md) for file provenance and [Chapter 01](01_Boot_Service_and_Windows_Boundaries.md) for the dated Fortnite launch. Technical chapters pair each Mermaid diagram with its evidence source or platform contract.

| Chapter | What was inspected |
| --- | --- |
| [00 · Sample inventory and lineage](00_Sample_Inventory_and_Lineage.md) | Ten PE images, outer runtime identity, derivative hashes and four streamed archive members |
| [01 · Boot, service and Windows boundaries](01_Boot_Service_and_Windows_Boundaries.md) | Launcher imports, setup and launch logs, matched x86 service-control calls |
| [02 · Driver image and derivative](02_Driver_Image_and_Derivative.md) | Sections, byte differences, certificate table, checksum and exception records |
| [03 · Kernel integration](03_Kernel_Integration.md) | Driver entry wrapper, static Filter Manager dependency and Windows kernel boundaries |
| [03a · Driver startup, handoff and return status](03a_Driver_Startup_Flow.md) | Security-cookie validation, first inter-section handoff and the return-value boundary |
| [04 · Hardware, platform and attestation](04_Hardware_Platform_and_Attestation.md) | TPM import thunks and direct Windows-side references, English diagnostics and Epic tournament requirements |
| [05 · User-mode runtime DLL](05_User_Mode_Runtime.md) | PE regions and exports, service and process handling, mapped resources and diagnostic dispatch |
| [05a · EOS SDK DLL](05a_EOS_SDK_DLL.md) | Anti-cheat exports and x64 function entries, eight representative public wrappers, client/server and peer flows |
| [05b · Communication boundaries](05b_Communication_Flows.md) | Dated CDN exchange, local Windows object coordination and 15 public message wrappers |
| [06 · Diagnostics and integrity](06_Diagnostics_Integrity_and_Confidence.md) | Runtime-to-localisation-to-log correlation, integrity claim boundaries and historical category review |
| [06a · Logging and reporting](06a_Logging_and_Reporting.md) | Binary-attributed message formats, setup outcome counts and local versus SDK reporting |
| [06b · Detection and enforcement](06b_Detection_Enforcement_and_Bans.md) | Diagnostic code references, action callbacks and the permanent-ban message |

The [saved PE measurements](pe-measurements.json) can be regenerated from the local samples. The [historical index](../README.md) and [topic reference](../../RESEARCH_INDEX.md) provide the earlier research and supporting platform material.
