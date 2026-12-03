# Artifact analysis

The [baseline SHA-256 manifest](baseline-sha256.tsv) records 2,376 files present at the start of the review, including ignored local material. Each row gives a root-relative path, size in bytes and a full file digest. The manifest covers 45 sample files, 40 script and output files, 2,281 local reference-tool files, the original eight `docs/` files, the original root README and `.gitignore`. Git administrative directories and new research pages are outside the baseline. Some ignored files require the full local workspace.

| Corpus area | Materials and interpretation |
| --- | --- |
| `samples/01_Service_and_Driver/` | Original service, older backup-named service, native driver and undated setup log. PE fields identify local builds. The log records operations without tying them to those exact executable bytes. |
| `samples/02_Game_Launchers_and_SDK/` | Generic bootstrapper and INI, secondary launcher, protected launcher and Epic SDK. The main game image is outside the baseline. |
| `samples/03_Game_EasyAntiCheat_Folder/` | Setup executable, active and default configuration, certificate material, splash, localisation and bundled license notices. The 17 localisation files are interface text. |
| `samples/04_Cached_Runtime_Module_prod-fn/` | Cached payload, SHA-1 and ETag sidecar, binary settings and a dated acquisition/launch report. The binary settings format has not been interpreted. |
| `samples/Unpacked_EAC/` | Patched driver image, labelled assembly listing, and two byte-identical derived runtime images. |
| `scripts/` | Historical analysis and emulation sources and one retained extracted strings report. A script is evidence of the intended analysis method. It takes captured output to support what a run reported. |
| `Tools/` | Local third-party tooling and prior work under `Earlier Native Unpacking`, `Online_Tools` and `Reference_Devirtualizers`. The manifest inventories contents. These materials are excluded as independent proof of product behavior. |

## Lineage checks

- The cached payload's SHA-1 matches the companion sidecar. The [baseline manifest](baseline-sha256.tsv) uses SHA-256 as the reference fingerprint. The log and cache agree on 32,524,216 bytes. The historical log lacks a content digest. [E03](../14-evidence-register/README.md#e03).
- The derived `.decrypted.bin` and `.unpacked.dll` share SHA-256 `c88e0df5cbc8ce3031aac5d4e842d32a6300c7bad467152c06897c4c93110f50`. Treat them as one binary observation. The outer cached payload has a different digest. [E08](../14-evidence-register/README.md#e08).
- The original and patched driver have distinct digests despite matching length, PE version, timestamp and certificate-table size. The assembly header explicitly describes transformations. Use original bytes for loader metadata and label any listing observation as derived. [E09](../14-evidence-register/README.md#e09).

The original root overview is preserved byte-for-byte in [the historical snapshot](original-root-readme.txt). Its relative paths are written for its original repository-root location. Continue with the [PE observations](pe-observations.md), [build chronology](../12-version-history/README.md) or [BattlEye methodology comparison](comparative-methodology.md).
