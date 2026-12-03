# Fortnite integration

The captured title bundle declares Fortnite as the product title, `FortniteClient-Win64-Shipping.exe` as the game executable, `prod-fn` as the product, `fn` as the sandbox and `62a9473a2dca46b29ccf17577fcf42d7` as the deployment. Active and default settings agree after parsing. Launch-control flags are represented as JSON strings. The dated log reproduces the major title selectors. [E01](../14-evidence-register/README.md#e01).

## Related launch images

| Role | Local identity and evidence |
| --- | --- |
| Generic bootstrapper | `FortniteBootstrapper.exe` is an AMD64 GUI image with no fixed file version. The adjacent INI names `./FortniteLauncher.exe`, selects a relative client directory and requests wait-for-exit. |
| Secondary launcher | `FortniteLauncher.exe` is an AMD64 GUI image with only `KERNEL32.dll` in the ordinary import directory. Its fixed version is absent and its COFF timestamp is zero. Its complete handoff is unresolved. |
| Protected EAC launcher | `FortniteClient-Win64-Shipping_EAC_EOS.exe` is an AMD64 GUI image at 2.0.0.0. The 2026-11-18 launcher log also identifies an x86-64 bootstrapper 2.0.0. The log and file version agree, with no logged binary digest. |
| Game and SDK | The log names the game executable, which is outside this baseline. The sampled EOS SDK has the Fortnite-labelled product-version string. Sampled exports alone cannot prove how the game calls the SDK. |

The [PE observations](../13-artifact-analysis/pe-observations.md) and [bootstrapper component chapter](../04-user-mode-components/protected-bootstrapper.md) detail local evidence. The [lifecycle](../10-component-lifecycle/README.md) goes from the logged settings load through the reported runtime download and process exit.

## Public competitive policy

Epic's policy expanded from TPM 2.0 and Secure Boot for qualifying Windows tournaments from 2025-02-27 to Secure Boot, TPM and IOMMU for PC players across all tournaments from 2026-02-19. Its competitive announcement also identifies EAC kernel-level protection in Fortnite. The support material describes match-removal symptoms tied to measured boot and PCR validation. These sources do not identify the implementing capture build or the mode of the local run. [Epic 2025 support](https://www.epicgames.com/help/c-34254770/c-45529661/a17911497), [Epic 2026 announcement](https://www.fortnite.com/competitive/rules-guidelines/rules-library/new-fortnite-anti-cheat-pc-requirements-and-latest-legal-action?region=NAC) and [Epic validation error support](https://www.epicgames.com/help/c-34254770/c-38015632/a17540496).

See [platform integrity](../06-security-mechanisms/platform-integrity/README.md), [E15](../14-evidence-register/README.md#e15) and [E16](../14-evidence-register/README.md#e16).
