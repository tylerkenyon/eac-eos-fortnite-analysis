# 02 — Kernel driver image and transformed derivative

This chapter independently inspects the original `EasyAntiCheat_EOS.sys` v3.2.0.0 and the local `EasyAntiCheat_EOS.deobf.sys` derivative. The byte comparison identifies a transformation confined to one executable section. The original and derivative retain the same headers, exception table, initial entry wrapper and embedded certificate table. They have different SHA-256 digests, and the derived image retains a PE checksum that no longer matches its bytes.

## 1. Binary identity and method

| Field | Original | Local derivative |
| --- | --- | --- |
| File size | 39,930,520 bytes | 39,930,520 bytes |
| Image type | AMD64 PE32+, Native | AMD64 PE32+, Native |
| Fixed file version | 3.2.0.0 | 3.2.0.0 |
| COFF timestamp field | 1,794,385,516, corresponding to 2026-11-11 08:25:16 UTC | Same field |
| CodeView PDB basename | `Core.pdb` | `Core.pdb` |
| SHA-256 | `70b07d9fb1e9d8a1b2b3eba16a79b317e5a0131a08b923fca31dd0dfebf59c9f` | `e882a24dabd5f43ba36bb54b1ce42dadf17e0b02ebef6f34020c1839d683fb81` |
| Stored PE checksum | `0x02620CB5` | `0x02620CB5` |
| Recomputed PE checksum | `0x02620CB5` | `0x0261D420` |

The comparison used pefile 2024.8.26 for the PE headers, directories and checksum, Python for the full-file positional comparison, and Capstone 5.0.7 for the initial entry wrapper. Both local images were read as files. The derivation relationship is supported by the [historical listing](../../samples/Unpacked_EAC/EasyAntiCheat_EOS.deobf.asm) and independently observed layout and metadata equality. The timestamps and CodeView basenames are image fields. A release date, full compiler provenance and correspondence to a loaded system image need separate evidence. [Original image](../../samples/01_Service_and_Driver/EasyAntiCheat_EOS.sys) · [Derived image](../../samples/Unpacked_EAC/EasyAntiCheat_EOS.deobf.sys) · [Baseline digests](../13-artifact-analysis/baseline-sha256.tsv) · [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

```mermaid
flowchart LR
    A["Original SYS"] --> C["Parse PE layout and directories"]
    B["Derived SYS"] --> C
    A --> D["Compare bytes at equal file positions"]
    B --> D
    C --> E["Same headers and table layout"]
    D --> F["123,165 differing bytes"]
    F --> G["All differences in unnamed executable section [8]"]
    C --> H["Recompute PE checksum per file"]
    H --> I["Stored checksum matches original"]
    H --> J["Stored checksum differs from derivative"]
```

## 2. Section map and file layout

The original declares nine section headers, three with an empty name field. Square-bracketed numbers are one-based PE section ordinals throughout this chapter. The earlier chapter's large section called “Section 7” is ordinal [8] with this convention. Ordinal [7] identifies the smaller unnamed executable section. The binary contains one top-level PE header describing these sections. Calling an internal region a separate image requires evidence beyond a boundary inside a section.

| Ordinal | Name | Virtual bytes | Raw bytes | Declared memory flags | Original byte entropy | Bytes changed in derivative |
| ---: | --- | ---: | ---: | --- | ---: | ---: |
| 1 | `.text` | 2,531,044 | 2,531,328 | RX | 6.750 | 0 |
| 2 | `.rdata` | 686,372 | 686,592 | R | 6.033 | 0 |
| 3 | `.data` | 331,008 | 8,704 | RW | 3.359 | 0 |
| 4 | Unnamed | 31,716 | 31,744 | R | 0.000 | 0 |
| 5 | `.rsrc` | 816 | 1,024 | R | 2.755 | 0 |
| 6 | `.reloc` | 12,840 | 13,312 | R | 5.404 | 0 |
| 7 | Unnamed | 31,232 | 31,232 | RX | 6.467 | 0 |
| 8 | Unnamed | 36,540,416 | 36,537,856 | RX | 6.680 | 123,165 |
| 9 | `.pdata` | 69,632 | 66,560 | R | 6.567 | 0 |

The declarations use 4,096-byte memory alignment and 512-byte file alignment. The headers occupy 1,024 bytes and the mapped image size field is 40,251,392 bytes. The large unnamed section accounts for about 91.5% of the file by raw byte count. It carries extensive executable ranges and unwind data, discussed below. Its entropy is a statistic over the section's on-disk byte values. It cannot resolve how much content is code, constant data or transformed material. The entirely zero raw span in section [4] accounts for its entropy of zero. In `.data`, the much larger virtual size describes additional mapped extent beyond file-backed initial values. [Microsoft PE section layout](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

The relocation directory is 12,840 bytes and yields 6,276 AMD64 `DIR64` relocation entries plus eight type-zero padding records. The 320-byte load configuration, 56-byte debug directory and 40-byte import directory lie in `.rdata`. The import-address-table directory spans 16 bytes. The embedded certificate-table directory is addressed by a **file offset** under the PE format and was excluded from RVA-to-section classification.

```mermaid
flowchart TD
    P["PE optional header"] --> S["Section table"]
    S --> TXT["Executable [1] .text and unnamed [7] and [8]"]
    S --> DAT["Read-only, writable, resource and relocation sections"]
    P --> R["RVA-addressed directories"]
    R --> I["Import and IAT in .rdata"]
    R --> X["Exception table in .pdata"]
    R --> F["Base relocations in .reloc"]
    P --> O["Security directory takes a file offset"]
    O --> Z["21,144-byte certificate table at end of file"]
```

## 3. Exception and unwind coverage

The PE exception directory designates 66,540 bytes inside `.pdata`, whose raw section contains 66,560 bytes. Reading the directory as 12-byte AMD64 `RUNTIME_FUNCTION` records yields **5,545 rows**. The directory size controls this count. The extra raw section padding is outside the directory. Each row gives an image-relative beginning, exclusive end and unwind metadata address. Consequently a row establishes a range advertised to the Windows unwinder. It is an unreliable substitute for a function count or a call-graph node set because leaf routines can lack unwind entries and more than one entry may describe different regions of a routine. [Microsoft x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64).

| Code start and end-minus-one in | Unwind metadata in | Rows | Evidence |
| --- | --- | ---: | --- |
| `.text` [1] | `.rdata` [2] | 1,503 | All row endpoints in the stated code section |
| Unnamed executable [7] | Unnamed executable [7] | 1 | One row and its unwind record in the smaller executable section |
| Unnamed executable [8] | Unnamed executable [8] | 4,041 | All row endpoints and unwind targets in the large executable section |
| **Total** | | **5,545** | Same directory bytes in both files |

The begin RVAs were monotonically ordered. Each beginning preceded its exclusive end. The test found no overlaps or unwind targets unaligned to four bytes. The version bits of the first unwind byte were 1 for 5,541 rows and 2 for four. The original PE entry-point address lies within exactly one runtime-function range. These are structural checks on the metadata. Proving the metadata describes the derivative's modified code correctly would require semantic validation of the affected routines. The byte comparison demonstrates that the transform retained the existing directory rather than having regenerated it.

```mermaid
flowchart LR
    A["66,540 bytes from exception data directory"] --> B["5,545 twelve-byte records"]
    B --> C["Validate ordered non-overlapping code ranges"]
    B --> D["Locate aligned unwind records by section"]
    C --> E["1,503 rows in .text"]
    C --> F["1 row in unnamed section [7]"]
    C --> G["4,041 rows in unnamed section [8]"]
    D --> E1["The .text rows point to .rdata"]
    D --> F1["The unnamed code rows point within their section"]
```

## 4. What the derivative comparison establishes

Every difference falls within the raw byte span for section [8]. Its 123,165 changed bytes represent about 0.337% of that section by raw length. The changes count bytes that differ at equal file positions. The historical listing's branch-rewrite count is a claim about transformations, a different unit of measure. A full-file byte comparison cannot establish that count. The unchanged entry bytes and exception metadata support using the derivative to cross-check those limited structures. They do not validate derived control flow against the original across the modified section.

Both files end in the same 21,144-byte certificate table. The first `WIN_CERTIFICATE` record declares the entire table length, revision `0x0200` and type `0x0002`, which denotes a PKCS signed-data entry. The file comparison establishes identical certificate bytes. Image authentication depends on the signed-image hash, signature, chain and applicable Windows policy. The matching table does not convey trust from the original to the derivative. The PE checksum is a separate, non-cryptographic check on file contents. [Microsoft PE attribute certificates](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-attribute-certificate-table-image-only) · [Windows kernel-mode code signing](https://learn.microsoft.com/en-us/windows/security/operating-system-security/driver-security/kernel-mode-code-signing-and-integrity).

```mermaid
flowchart TB
    O["Original file"] --> T["Read stored certificate table"]
    D["Derived file"] --> T
    T --> M["Certificate bytes match"]
    O --> A["Compare executable section bytes"]
    D --> A
    A --> C["Executable bytes differ"]
    M -. "requires signer and trust verification" .-> U["Signature and host load outcome unverified"]
    C -. "different binary input" .-> U
```

## 5. Reproduction and interpretation

1. Compute SHA-256 on each complete image, then compare lengths and count differing byte positions. For each section, count over its raw file extent. Confirm that the aggregate equals the full-file count before claiming all changes fall inside a section.
2. Parse the exception directory using the AMD64 record width. Classify code endpoints and unwind-info RVAs by section and validate range order, overlap and alignment. Compare the directory bytes between originals and derivatives.
3. Recompute the PE checksum independently from the stored field. Interpret the Security directory pointer as a file offset and compare the complete table span as bytes.
4. Disassemble just the labelled initial entry slice in the **original** image, then compare that slice byte-for-byte with the derivative. See [03 — Kernel integration](03_Kernel_Integration.md) for what those bytes establish.

The measured section layout and unwind records support distinguishing major code and metadata regions. They leave whole-image tool attribution, identity of transformed handlers, execution reachability and build-to-build stability open. The [historical driver chapter](../02_Driver_Obfuscation_and_Devirt.md) remains the source for the earlier analyst's hypotheses and [the evidence register](../14-evidence-register/README.md#e09) links the two images to their lineage.
