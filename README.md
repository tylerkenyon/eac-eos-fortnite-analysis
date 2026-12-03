# Easy Anti-Cheat EOS research reference

This repository documents the Windows EAC-EOS components in a local Fortnite `prod-fn` capture. The [numbered research chapters](docs/chapters/README.md) follow the original sequence and lead from each claim to the inspected sample, decoded instructions, captured log or public integration contract.

| Chapter | Findings |
| --- | --- |
| [00 — Inventory](docs/chapters/00_Sample_Inventory_and_Lineage.md) | Ten PE images and four archive members checked directly |
| [01 — Boot and service](docs/chapters/01_Boot_Service_and_Windows_Boundaries.md) | Timestamped launch, three launcher images and repeatable SCM call references |
| [02 — Driver image](docs/chapters/02_Driver_Image_and_Derivative.md) | Section layout, original-to-derived byte comparison, checksum and unwind table |
| [03 — Kernel integration](docs/chapters/03_Kernel_Integration.md) | Disassembled entry wrapper, parsed Filter Manager dependency and Windows boundaries |
| [03a — Driver startup flow](docs/chapters/03a_Driver_Startup_Flow.md) | Security-cookie helper, handoff into the driver body and return-status propagation |
| [04 — Hardware and attestation](docs/chapters/04_Hardware_Platform_and_Attestation.md) | TPM call thunks in the x86 binaries and documented tournament requirements |
| [05 — Runtime DLL](docs/chapters/05_User_Mode_Runtime.md) | Static traces for Windows service state, file mapping, event handling, cleanup and diagnostics |
| [05a — EOS SDK DLL](docs/chapters/05a_EOS_SDK_DLL.md) | 57 anti-cheat-related export targets and eight disassembled public wrappers |
| [05b — Communication flows](docs/chapters/05b_Communication_Flows.md) | Recorded CDN transfer, local mapped-view and event lifetime, 15 SDK message wrappers |
| [06 — Diagnostics and integrity](docs/chapters/06_Diagnostics_Integrity_and_Confidence.md) | Cross-artifact case studies and the evidence available for the historical mechanism categories |
| [06a — Logging and reporting](docs/chapters/06a_Logging_and_Reporting.md) | Launcher and setup format call sites, actual records and SDK reporting interfaces |
| [06b — Detection and enforcement](docs/chapters/06b_Detection_Enforcement_and_Bans.md) | Runtime diagnostic code references, session actions, sanction exports and SDK ban-message references |

The supplied [measurement output](docs/chapters/pe-measurements.json) records PE sections, directories, import and export data, and selected x86 code-reference counts. [Chapter 00](docs/chapters/00_Sample_Inventory_and_Lineage.md#3-reproduce-the-measurements) describes how to rerun the tool on the same local samples.

| Start here | What it answers |
| --- | --- |
| [Research index](RESEARCH_INDEX.md) | Where to find the architecture, Fortnite integration, methods and supporting studies |
| [Component index](COMPONENT_INDEX.md) | Which builds, roles and interfaces are represented |
| [Security mechanisms index](SECURITY_MECHANISMS_INDEX.md) | Which defenses and diagnostic boundaries have support |
| [Artifact index](ARTIFACT_INDEX.md) | What was collected and how to confirm byte identity |
| [Evidence index](EVIDENCE_INDEX.md) | How to trace a claim to its observations and limits |
| [Glossary](GLOSSARY.md) | How terminology is used in this reference |
| [Research limitations](RESEARCH_LIMITATIONS.md) | Where earlier claims were narrowed and questions remain open |
| [Changelog](CHANGELOG.md) · [Research progress](RESEARCH_PROGRESS.md) | What changed and what a later review can build on |

Many thanks to Gemini 4 Hydrogen!

The [historical chapters](docs/README.md) remain available with original attribution. The [original root overview](docs/13-artifact-analysis/original-root-readme.txt) is archived byte-for-byte. Proprietary samples and local tools remain governed by the existing [Git ignore rules](.gitignore).
