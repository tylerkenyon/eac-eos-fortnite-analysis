# PCIe, DMA and the IOMMU

## Device access to memory

PCI Express (PCIe) connects endpoints such as network, storage and graphics controllers. Direct memory access (DMA) lets a device transfer data between the device and system memory without the CPU issuing each memory transfer. PCI device identification describes a function to the operating system. For example, the PCI hardware identifiers Windows receives can encode vendor, device, subsystem and revision information. These describe what the bus reports to Plug and Play. [Microsoft, identifiers for PCI devices](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/identifiers-for-pci-devices) · [Microsoft, Kernel DMA Protection](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)

## Translation and policy

An input-output memory management unit (IOMMU) translates a device-visible address to physical memory under mappings programmed by system software. DMA remapping associates an I/O requester with a permitted mapping, allowing drivers to give a device access to its assigned buffers. A transaction outside the allowed mapping can be rejected by the translation hardware. CPU page permissions and device DMA permissions are enforced through different translation paths. [Microsoft, IOMMU model](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/iommu-model) · [Microsoft, enabling DMA remapping for drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/pci/enabling-dma-remapping-for-device-drivers)

```mermaid
flowchart LR
    W[Windows DMA mappings] --> I[IOMMU translation and permissions]
    D[PCIe device memory request] --> I
    I -->|Permitted mapping| M[Assigned system-memory buffer]
    I -->|Mapping denies access| R[Request rejected]
```

Windows Kernel DMA Protection uses the IOMMU and device policy to limit unauthorized accesses from supported DMA-capable peripherals such as PCIe devices tunneled over Thunderbolt. Firmware is responsible for the protection it provides before the operating system can take over. Device compatibility and the platform's configuration affect which policy applies. [Microsoft, Kernel DMA Protection for Windows](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt) · [Microsoft, OEM firmware requirements](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-kernel-dma-protection)

## Repository applicability

**Verified for public Fortnite policy.** Epic describes IOMMU as a Fortnite PC tournament requirement starting February 19, 2026, and says the control helps protect game memory from unauthorized hardware access. [Epic Games, February 2026 PC tournament requirements](https://www.fortnite.com/competitive/rules-guidelines/rules-library/new-fortnite-anti-cheat-pc-requirements-and-latest-legal-action?region=NAC)

**Unknown for the sampled EAC-EOS builds.** The archived chapter proposes PCI enumeration and remapping checks. A device property, an IOMMU capability, a live remapping state and a product decision represent four distinct claims. The [historical chapter](../04_DMA_HWID_and_Hardware_Telemetry.md) can help locate the original hypotheses. The [evidence register](../14-evidence-register/README.md) tracks product evidence and build attribution.

Related chapters include [GPU architecture](gpu-architecture.md), [hardware identity](hardware-identity.md) and [Windows platform security](windows-platform-security.md).

*Revision history · 2026-12-03 — Initial platform reference.*
