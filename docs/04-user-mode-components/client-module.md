# Cached client module

The [original cache object](../../samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac) is a separately retrieved client-module artifact in the `prod-fn` cache group. The cache metadata and launcher log identify different properties of the delivery. A derived PE image gives a third view for static inspection.

## Original cache identity

| Observation | Classification and scope |
| --- | --- |
| Original length is 32,524,216 bytes. Its header does not start with the PE DOS signature | **Verified** from the cache object |
| SHA-1 is `a7c115fbbcfb765b8a73940f715ea0c6cff34c90` | **Corroborated** by a direct byte hash and [cache metadata](../../samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac.metadata) |
| Launcher reported the same payload length for the Fortnite deployment on 2026-11-18 UTC | **Verified** as a [launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log) observation. The link between this run and the exact cached bytes is **Inferred**, since the log omits a payload digest |

The metadata has a SHA-1 value and an ETag field. This associates measured bytes with a local cache record. A matching hash in that record does not establish who authored it or what publisher verification the launcher used. A binary `settings.bin` file is present beside the metadata. Its schema and influence on module behavior are **Unknown**. [Cryptographic architecture](../09-cryptographic-architecture/README.md)

## Static evidence from the derivative

The [derived runtime DLL](../../samples/Unpacked_EAC/easyanticheat_x64.unpacked.dll) is an AMD64 GUI PE image. It has a DLL characteristic, two static import libraries (`KERNEL32.dll` and `ADVAPI32.dll`), five named exports, and no PE version resource. Its PE/COFF timestamp decodes to 2026-11-11 09:13:53 UTC. Its SHA-256 is `c88e0df5cbc8ce3031aac5d4e842d32a6300c7bad467152c06897c4c93110f50`. These are **Verified** derivative properties. Its export count does not establish a supported external API or a call made by Fortnite.

The [historical strings output](../../scripts/output/unpacked_dll_strings.txt) provides candidate labels and components for interpretation. Without a verified reference and reachable call path, a label does not establish execution, a message format, or an enabled security check. Transformed DLL bytes and the log's successful initialization message support different conclusions. Initialization order within the DLL, error propagation, teardown and runtime configuration are **Unknown**. [Evidence register](../14-evidence-register/README.md) · [Component lifecycle](../10-component-lifecycle/README.md)
