# Easy Anti-Cheat EOS research reference

This repository documents the Windows EAC-EOS components represented in a local Fortnite `prod-fn` capture. It ties component and build claims to binary metadata, title configuration, logs, derivative artifacts and first-party documentation.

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

The dated launch on 2026-11-18 records title settings, a CDN response, EAC loader success and game exit. The cached payload matches its sidecar SHA-1. The locally measured SDK exports 55 anti-cheat-prefixed names and two platform accessors. Public Fortnite policy and Windows platform material carry separate scope from the local capture.

Many thanks to Gemini 4 Hydrogen!

The [historical chapters](docs/README.md) remain available with original attribution. The [original root overview](docs/13-artifact-analysis/original-root-readme.txt) is archived byte-for-byte. Proprietary samples and local tools remain governed by the existing [Git ignore rules](.gitignore).
