# PE observations

Read-only inspection used pefile 2024.8.26. File sizes and full hashes are in the [baseline](baseline-sha256.tsv). Values below are encoded header/resource data. COFF field interpretation follows the [Windows PE specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

| Image | Machine / subsystem | Fixed file version | Ordinary import DLLs | Named exports | Certificate-table bytes |
| --- | --- | --- | ---: | ---: | ---: |
| Service and backup (each) | x86 / console | 1.5.9.0 and 1.5.8.0 | 9 | 0 | 10,680 |
| Setup | x86 / console | 1.5.3.0 | 9 | 0 | 12,072 |
| Original kernel driver | AMD64 / native | 3.2.0.0 | 1 | 0 | 21,144 |
| Patched driver derivative | AMD64 / native | 3.2.0.0 | 1 | 0 | 21,144 |
| Fortnite bootstrapper | AMD64 / GUI | Absent | 8 | 0 | 10,680 |
| Secondary Fortnite launcher | AMD64 / GUI | Absent | 1 | 0 | 10,680 |
| Protected Fortnite launcher | AMD64 / GUI | 2.0.0.0 | 14 | 0 | 10,680 |
| EOSSDK shipping DLL | AMD64 / console | 1.20.4310.0 | 29 | 1,086 | 21,392 |
| Derived runtime (two identical files) | AMD64 / GUI | Absent | 2 | 5 | 10,680 |

Subsystem identifiers are image header values. For a DLL, a subsystem label does not imply a UI or an independently runnable program.

The setup, current service and backup list the same nine ordinary import DLLs with matching import counts. These span Windows core functions, service and security support, user shell and COM, networking, certificate APIs, cryptographic key support and TBS. The protected launcher covers core, user-interface and networking libraries among others. The secondary launcher declares only `KERNEL32.dll`. The derived runtime declares `KERNEL32.dll` and `ADVAPI32.dll`. The EOS SDK has six additional delay-load DLLs, covering media, audio or graphics. Library groups describe dependencies in this image, with individual SDK feature activation left open.

CodeView records supply PDB basenames for the driver, service/setup family and some launch images. They are build breadcrumbs. A PDB name in a PE does not supply debug symbols or certify the compiler. See [version history](../12-version-history/README.md) for raw timestamp interpretation and [E05–E09](../14-evidence-register/README.md#e05) for build-specific conclusions.

## Reproduce the classification

Hash each file from the local baseline, then inspect the PE signature and machine, optional-header subsystem, version resource, ordinary and delay-load import directories, named export entries, debug-directory type and certificate-table size. Count SDK anti-cheat families by exact name prefix, with the two platform accessors counted separately. Use the original PE when reporting loader-visible metadata and deduplicate derivative images by SHA-256. Verify file signing independently of this metadata pass if making a signature claim.
