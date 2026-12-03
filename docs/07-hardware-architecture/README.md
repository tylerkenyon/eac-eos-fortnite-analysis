# Hardware and platform architecture

The Windows hardware and firmware layers can enforce memory isolation, constrain early-boot execution, and provide evidence for a verifier. These chapters explain the mechanisms and connect them to questions raised by the archived EAC-EOS research. Platform statements are sourced to Microsoft or standards bodies. EAC-EOS build applicability remains unknown wherever the [evidence register](../14-evidence-register/README.md) lacks direct product evidence.

| Chapter | Boundary or question |
| --- | --- |
| [PCIe, DMA and the IOMMU](pcie-dma-iommu.md) | Which system-memory pages may a peripheral access? |
| [USB and HID](usb-hid.md) | How does device-reported data become input an application can consume? |
| [CPU protections and virtualization](cpu-virtualization.md) | How do processor permissions constrain execution, and how does the hypervisor isolate protected state? |
| [UEFI and firmware trust](uefi-secure-boot.md) | Which early boot images may start under platform policy? |
| [TPM and platform attestation](tpm-attestation.md) | What can a verifier establish about a measured boot? |
| [Hardware identity](hardware-identity.md) | Which fields describe a device type, an installed instance, or cryptographically backed identity? |
| [GPU architecture](gpu-architecture.md) | How are graphics command execution and access to system memory isolated? |
| [Windows platform security](windows-platform-security.md) | How do those controls compose across the boot and runtime lifecycle? |

[Historical hardware chapter](../04_DMA_HWID_and_Hardware_Telemetry.md) · [Research index](../../RESEARCH_INDEX.md)
