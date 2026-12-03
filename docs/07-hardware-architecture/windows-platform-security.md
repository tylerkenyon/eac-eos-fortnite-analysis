# Windows platform security

Windows composes controls across several trust boundaries. Firmware policy determines which early boot images may execute. Windows extends verification to operating-system startup. A TPM can attest measurements from that startup. During runtime, the hypervisor, CPU and IOMMU enforce different memory and execution boundaries. A platform capability can be available, configured and effective at distinct points in the lifecycle. [Microsoft, Windows hardware security](https://learn.microsoft.com/en-us/windows/security/hardware-security/) · [Microsoft, securing the Windows boot process](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/secure-the-windows-10-boot-process)

| Control | Security responsibility | Detail |
| --- | --- | --- |
| Secure Boot and Trusted Boot | Validate the chain from firmware into Windows startup under applicable policy. | [UEFI and firmware trust](uefi-secure-boot.md) |
| Measured Boot and a TPM quote | Provide evidence of selected startup state for verification. | [TPM and platform attestation](tpm-attestation.md) |
| VBS and memory integrity | Isolate selected Windows security services and enforce kernel code-integrity rules at runtime. | [CPU protections and virtualization](cpu-virtualization.md) |
| CPU execute permissions and shadow stacks | Enforce page execution permissions and return-address integrity. | [CPU protections and virtualization](cpu-virtualization.md) |
| IOMMU and Windows Kernel DMA Protection | Constrain eligible peripherals' access to system memory. | [PCIe, DMA and the IOMMU](pcie-dma-iommu.md) |

## Repository applicability

**Verified for public Fortnite policy.** Epic's February 2026 announcement set a requirement for Secure Boot, TPM and IOMMU for PC players in all Fortnite tournaments starting February 19. Epic also documents tournament match-removal errors under Easy Anti-Cheat that reference Measured Boot and PCR validation. The named products, dates and modes set the scope of these observations. [Epic Games, February 2026 PC tournament requirements](https://www.fortnite.com/competitive/rules-guidelines/rules-library/new-fortnite-anti-cheat-pc-requirements-and-latest-legal-action?region=NAC) · [Epic Games, Secure Boot validation errors](https://www.epicgames.com/help/c-34254770/c-38015632/a17540496)

**Unknown for the sampled EAC-EOS builds.** The component that evaluates each platform setting, the criteria it applies and the scope of any resulting report need build-level implementation evidence. See the [evidence register](../14-evidence-register/README.md).

*Revision history · 2026-12-03 — Initial platform reference.*
