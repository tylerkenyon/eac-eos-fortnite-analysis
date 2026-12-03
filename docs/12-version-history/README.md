# Build identity and version history

This chapter identifies the launcher, setup helper, Windows service, kernel driver, EOS SDK and cached module in the local Fortnite collection. It covers component versions and recorded observations for this snapshot. The [artifact index](../../ARTIFACT_INDEX.md) identifies local files by SHA-256, and the [evidence register](../14-evidence-register/README.md) records what those artifacts support.

## PE file metadata

The table records the machine type, fixed file version and raw COFF timestamp read from each local image with `pefile` 2024.8.26. Where a fixed version resource exists, its file and product version values agree. The two 32-bit version fields yield four 16-bit version components. A COFF timestamp expressed as UTC gives a comparable header value. The release date, acquisition date and rollout order each require separate evidence. A zero COFF timestamp carries no meaningful date. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) · [Microsoft fixed version resource](https://learn.microsoft.com/en-us/windows/win32/api/verrsrc/ns-verrsrc-vs_fixedfileinfo)

| Component or derivative | Local file | Machine | Fixed version | Raw COFF stamp | UTC rendering |
| --- | --- | --- | --- | --- | --- |
| Setup helper | `EasyAntiCheat_EOS_Setup.exe` | x86 | 1.5.3.0 | 1773751225 | 2026-03-17 12:40:25 |
| Fortnite bootstrapper | `FortniteBootstrapper.exe` | x64 | No fixed version found | 1777483664 | 2026-04-29 17:27:44 |
| Backup-named service image | `EasyAntiCheat_EOS.exe.bak` | x86 | 1.5.8.0 | 1780571891 | 2026-06-04 11:18:11 |
| Service image | `EasyAntiCheat_EOS.exe` | x86 | 1.5.9.0 | 1788963648 | 2026-09-09 14:20:48 |
| EOS SDK | `EOSSDK-Win64-Shipping.dll` | x64 | 1.20.4310.0 | 1792779917 | 2026-10-23 18:25:17 |
| EAC-labelled game launcher | `FortniteClient-Win64-Shipping_EAC_EOS.exe` | x64 | 2.0.0.0 | 1793187194 | 2026-10-28 11:33:14 |
| Kernel driver | `EasyAntiCheat_EOS.sys` | x64 | 3.2.0.0 | 1794385516 | 2026-11-11 08:25:16 |
| Intermediate Fortnite launcher | `FortniteLauncher.exe` | x64 | No fixed version found | 0 | Unset |
| Derived driver image | `EasyAntiCheat_EOS.deobf.sys` | x64 | 3.2.0.0 | 1794385516 | 2026-11-11 08:25:16 |
| Derived user-mode image | `easyanticheat_x64.unpacked.dll` | x64 | No fixed version found | 1794388433 | 2026-11-11 09:13:53 |

**Verified.** The two service files have distinct SHA-256 values and different fixed versions. That establishes two observed versions of the service image. The backup filename supplies a collection label. Its creation time, mechanism and deployment history remain unknown. The derived driver carries the same header timestamp and fixed version as its source sample, with a different digest. It represents an analysis derivative of the same build.

## Runtime cache and launch chronology

| Evidence | Classification | What it establishes |
| --- | --- | --- |
| [Launcher log](../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log), lines 1–9 and 17–29 | Verified | The log opens on **2026-11-18 at 16:41:18 UTC**, identifies Fortnite `prod-fn` / `fn`, and reports an x86-64 bootstrapper at **2.0.0**. It records HTTP 200, a 32,524,216-byte download and a successfully loaded status before the game window appears. |
| [Fortnite settings](../../samples/03_Game_EasyAntiCheat_Folder/Settings.json) and launcher log | Corroborated | The title, product, sandbox and deployment identifiers in the local title settings agree with those recorded at launch. These identify deployment context and provide no binary version. |
| [Cache sidecar](../../samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac.metadata) and local `easyanticheat_x64.eac` bytes | Verified | The sidecar contains `sha1` and `etag` fields. The stored SHA-1 `a7c115fbbcfb765b8a73940f715ea0c6cff34c90` matches a fresh digest of the local cache file. The ETag is an opaque HTTP validator with unknown generation semantics. [RFC 9110 §8.8.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.3) |
| Local cache and launcher log | Inferred | The title-scoped placement and exact byte count are consistent with the sampled download. Establishing byte-for-byte identity with the response requires a digest or equivalent response evidence linked to that transaction. |
| [Setup log](../../samples/01_Service_and_Driver/service.log) | Verified | The log records install, verify-and-install and uninstall attempts and outcomes. It uses time-of-day fields with no dates or timezone. It supplies neither a component version nor a dated timeline for the launcher session. |

The original cached `.eac` did not parse as a PE. Its identity in this collection is the local file digest and cache sidecar association. The 2026-11-11 09:13:53 value belongs to the derived DLL's COFF header. The bootstrapper log's `2.0.0` agrees in version numbering with the EAC-labelled launcher PE's `2.0.0.0`. The log entry alone cannot link that run to the exact hash of the local PE.

## Research history and applicability

The original research commits on **2026-12-02 UTC** include the initial collection and notes (`3aa65d7`), the legacy chapter reorganisation (`e08b7a6`) and addition of the derived driver listing (`b40cd91`). These are repository dates. File paths and filesystem timestamps describe the collection as copied and can change when files are moved. Assign each claim to the component and artifact hash that supports it. Applicability to other versions, installations, game deployments and subsequent CDN content remains unknown. See the [2026-12-03 documentation changes](../../CHANGELOG.md) and [historical inventory](../00_Sample_Inventory.md).
