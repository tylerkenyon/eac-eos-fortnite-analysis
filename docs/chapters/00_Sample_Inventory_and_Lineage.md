# 00 — Sample inventory, build identity and lineage

The primary subject is the Fortnite Windows `prod-fn` collection. The most recent dated local launch in the repository began on **2026-11-18 at 16:41:18 UTC**. This pass read ten PE images, including both DLLs and the original and derived driver. [Machine-readable observations](pe-measurements.json) and [SHA-256 inventory](../13-artifact-analysis/baseline-sha256.tsv) identify the bytes used in the following chapters.

## 1. Image groups and observed boundaries

| Image | Raw file bytes | Image type | Build or COFF observation | Use in this reference |
| --- | ---: | --- | --- | --- |
| `EasyAntiCheat_EOS.exe` | 1,041,336 | x86 console | 1.5.9.0 | Service implementation and Windows API references |
| `EasyAntiCheat_EOS.exe.bak` | 1,039,800 | x86 console | 1.5.8.0 | Earlier on-disk peer for import and code-reference comparison |
| `EasyAntiCheat_EOS_Setup.exe` | 985,896 | x86 console | 1.5.3.0 | Game-bundled setup family |
| `EasyAntiCheat_EOS.sys` | 39,930,520 | AMD64 native | 3.2.0.0 | Original driver, kernel import and unwind metadata |
| `FortniteBootstrapper.exe` | 3,155,896 | AMD64 GUI | No fixed version | Generic launcher and adjacent INI |
| `FortniteLauncher.exe` | 8,213,432 | AMD64 GUI | COFF field zero | INI target and separate evidence boundary |
| `FortniteClient-Win64-Shipping_EAC_EOS.exe` | 5,210,040 | AMD64 GUI | 2.0.0.0 | Protected launcher |
| `EOSSDK-Win64-Shipping.dll` | 47,839,632 | AMD64 DLL | 1.20.4310.0 | Public ABI and local wrapper disassembly |
| `easyanticheat_x64.unpacked.dll` | 32,524,216 | AMD64 DLL | COFF field 2026-11-11 09:13:53 UTC | Derived runtime, export and code-reference analysis |
| `EasyAntiCheat_EOS.deobf.sys` | 39,930,520 | AMD64 native | Same version and COFF as original | Transform comparison and listing provenance |

The original outer `easyanticheat_x64.eac` has the same byte length as the derivative and a different SHA-256. It has no directly parseable PE header. The sidecar matches the outer file's SHA-1. The dated log reports the same length for the download but has no response digest. These observations have different evidentiary weight.

## 2. Derived-file relationships

The files named `easyanticheat_x64.decrypted.bin` and `easyanticheat_x64.unpacked.dll` are identical by SHA-256. The captured archive `samples/Unpacked_EAC/Unpacked_EAC.7z` contains four members. Streaming each from the archive produced the same SHA-256 as its existing extracted counterpart. Those files are one set of derivatives with two identical runtime aliases. The added archive is corroboration of copy identity, and gives no independent execution evidence.

```mermaid
flowchart LR
    Payload["Outer cached .eac"] -->|"SHA-1 matches"| Sidecar["Cache metadata"]
    Log["2026-11-18 launch report"] -. "length agrees" .-> Payload
    Payload -. "derivative attribution in original notes" .-> Unpacked["Unpacked runtime PE"]
    Alias["Decrypted-bin filename"] -->|"identical SHA-256"| Unpacked
    Driver["Original kernel driver"] -->|"compare PE and bytes"| Derived["Derived driver PE"]
    Listing["Assembly listing"] -. "describes transformation" .-> Derived
    Archive["Four members of local 7z"] -->|"member digests agree"| Unpacked
    Archive -->|"member digests agree"| Derived
    Archive -->|"member digest agrees"| Listing
```

| Object | SHA-256 |
| --- | --- |
| Outer runtime payload | `127dbd7ffcbe0eb35218cd6946bdcf83515cfce21a4e84e4dcd93e3193cac4cf` |
| Both unpacked runtime aliases | `c88e0df5cbc8ce3031aac5d4e842d32a6300c7bad467152c06897c4c93110f50` |
| Original driver | `70b07d9fb1e9d8a1b2b3eba16a79b317e5a0131a08b923fca31dd0dfebf59c9f` |
| Derived driver | `e882a24dabd5f43ba36bb54b1ce42dadf17e0b02ebef6f34020c1839d683fb81` |
| Local archive | `b713676c944d6ddfdb6162a100cdc2cf1df50b5cb94e5085dee483b8d57800f9` |

## 3. Reproduce the measurements

Run the [read-only PE inspection script](../../scripts/static/measure_component_pe.py) from the repository root with pefile 2024.8.26 and compare its standard output with [the saved JSON](pe-measurements.json). The script reads file bytes and PE tables, scopes its named export listing to the small runtime and SDK anti-cheat families, and calculates full-file SHA-256 before interpreting the structure. It also counts x86 code-encoding candidates that resolve to selected Windows service-control and TPM import slots. It does not load an image.

```powershell
python scripts/static/measure_component_pe.py
```

For archive copy identity, list members with the local `tar -tf` implementation and hash the binary stdout of `tar -xOf` for each named member. Compare each streamed digest with the existing file and the baseline. No extraction to the repository is needed.

Use [version history](../12-version-history/README.md) for the raw COFF and resource versions. [Boot and service](01_Boot_Service_and_Windows_Boundaries.md) explains what the dated log can link to executing component roles.
