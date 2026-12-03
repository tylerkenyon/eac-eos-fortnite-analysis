# Research limitations and historical corrections

The strongest claims are byte identity, encoded metadata, exact export-prefix counts, scoped launch reports and first-party policy. The weakest ties are between the on-disk samples and active private functionality during a particular game session.

| Earlier description or unresolved area | Current assessment |
| --- | --- |
| 57 exports with the `EOS_AntiCheat` prefix | 55 begin with that prefix. Two additional names are platform interface accessors. [E07](../14-evidence-register/README.md#e07). |
| November 11 timestamp assigned to the cached payload | 09:13:53 UTC is a COFF field in the derived PE. The launcher log opens on November 18, and the deployed payload's original build date remains unknown. [E08](../14-evidence-register/README.md#e08). |
| Cache metadata as a runtime version record | The two observed fields are SHA-1 and ETag. Exact historic body identity remains unresolved because the log carries a byte count without a digest. [E03](../14-evidence-register/README.md#e03). |
| Backup left by a particular updater | The backup is an older, distinct PE. Its provenance does not identify the process that wrote it. [E06](../14-evidence-register/README.md#e06). |
| TBS imports as proof of TPM quote collection | The current service can call the listed TBS APIs. Epic separately reports tournament boot-validation errors. The captured artifacts leave the command, verifier and call chain unresolved. [E06](../14-evidence-register/README.md#e06), [E16](../14-evidence-register/README.md#e16). |
| Exhaustive detection catalogue | The preserved historical catalogue includes interpretations that exceed the available static and local log evidence. Detector activation, coverage, enforcement, exact IPC ownership and private telemetry remain unverified. [E11](../14-evidence-register/README.md#e11), [E13](../14-evidence-register/README.md#e13). |

## Evidence gaps

- The actual game image, a matched game call trace and remote policy records are absent from the repository baseline. Public SDK documentation offers example integration boundaries with no local call history.
- The dated launcher log reports success at the launcher layer. A correlated Windows service and driver trace would be needed to verify the exact loaded images for that run. Setup times lack calendar dates.
- The `base.cer` fields are parseable. A validated signature and provenance linking the certificate to its consumer would be needed to show an actual trust decision.
- Derived assembly and emulation code provide historical research context. The current review did not reproduce historical emulation or prove the reachability of claims from its output.
- The local comparator is a separate BattlEye collection with its own provenance. It benchmarks research practices. [Comparison](../13-artifact-analysis/comparative-methodology.md).

See [methodology](../01-research-methodology/README.md), [version history](../12-version-history/README.md) and the [unchanged historical chapters](../README.md).
