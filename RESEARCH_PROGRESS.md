# Research progress

## 2026-12-03

- Discovery started from the repository root. The initial Git working tree was clean. Read the master indexes and historical sample inventory, and enumerated the filesystem including ignored binaries and local tools.
- Identified a neighbouring BattlEye research checkout for a methodology comparison.
- Located original binaries, derived images, a patched assembly listing, extracted strings, launcher/setup logs and title configuration. Collection provenance before this checkout remains partly undocumented.
- In progress: hash the baseline, measure PE metadata, corroborate claims and write component, mechanism and platform references.

- Static evidence review completed. Fingerprinted 2,376 baseline files and measured PE metadata, cached payload/sidecar consistency, certificate fields and source/derivative relationships. Cross-checked public SDK and tournament-policy statements with Epic.
- Wrote the architecture, mechanism, platform, component, lifecycle, Fortnite, communication, cryptography, version and comparative research sections. Built an evidence register and documented exact boundary conditions for disputed historical claims.
- In progress: master navigation, preservation verification and repository-wide QA.

## Verification and handoff

- Completed phases 1–8. The root navigation, 18 numbered sections and individual mechanism chapters are in place. The reference adds 46 Markdown files, including a 16-entry evidence register and one comparative study. The root README now serves as the landing page.
- Checked 392 relative links and anchors across the current and historical Markdown references. All 47 current pages are reachable from the root README. All chapter directories have a README, and the new pages passed fence balance, trailing-whitespace and duplicate-paragraph checks.
- Rehashed all 2,376 baseline entries after writing. Every digest matched, with the original root README checked at its archived path. Historical chapters, samples, tools and scripts retain their original bytes.
- Repeated the configuration, runtime sidecar, derivative identity and SDK export checks. The full manifest, chronology and claim-level sources remain available in the [artifact index](ARTIFACT_INDEX.md) and [evidence index](EVIDENCE_INDEX.md).
- Open evidence questions are recorded in [research limitations](RESEARCH_LIMITATIONS.md). The dated session lacks a matched game or service/driver trace, private telemetry and verifier records. Historical emulation remains unreproduced in this review.

## Binary-backed chapter revision

- Started a second pass in the original numbered chapter style. The local workspace has both DLLs, the original x64 driver, the service and launcher images, and their saved derivatives. The separately added `Unpacked_EAC.7z` is outside the December 3 baseline.
- Initial work covers fresh PE directory/section measurements, static SDK and runtime entry analysis, original/derived driver comparison, and observed setup/launch chronology. Chapter diagrams will identify static relationships, recorded events and public contracts.

### Binary research verification

- Completed eight numbered chapters in the original 00–06 sequence, with a separate SDK chapter, and added six evidence records for the new measurements.
- Inspected both DLLs directly. Disassembled eight representative SDK wrappers and traced runtime service-state handling, the guarded mapping and cleanup paths, and the diagnostic key that corresponds to launch status 301.
- Cross-checked all ten measured PE digests with the baseline, repeated the SDK export and x86 import-reference checks, and verified the original and derivative driver checksums and byte difference. Streamed and hashed all four archive members against the local extracted copies.
- The saved PE dataset exactly reproduced from the new read-only tool. All 29 Mermaid diagrams parsed, and 520 local links and anchors resolved across 64 Markdown pages.
- The evidence confirms static structure and selected code paths. The recorded game session still lacks an attributable loaded-module digest, a full runtime trace, and private policy or verifier records.

### Driver, communication and enforcement follow-up

- Traced the original driver's immediate callees to the loader security-cookie helper and the first inter-section handoff. Compared 128 bytes across four original and derived startup windows.
- Decoded fifteen public SDK message wrappers and traced local Windows object acquisition, use and cleanup. The CDN timeline remains attributable to the launcher log.
- Matched launcher and setup record formats to decoded code. Confirmed two setup errors followed by the same processes reporting successful completion of their overall operations.
- Verified runtime references for four security-related diagnostic classes and two SDK code references to the permanent-ban message. The retained logs contain no matching enforcement occurrence or account-sanction record.
- Added four chapters, fourteen flowcharts and five register entries. All 43 chapter diagrams parsed, 595 relative links and anchors resolved, and the SDK export, instruction-reference and log-count checks passed.
