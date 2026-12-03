# CPU protections and virtualization

## Execution and control-flow protections

Hardware-enforced Data Execution Prevention (DEP) uses processor page permissions to prevent execution from memory marked non-executable. Hardware-enforced stack protection uses a protected shadow stack to validate return addresses. DEP applies at instruction fetch. Shadow-stack validation applies to the return path. In Windows, hardware-enforced stack protection can use Intel Control-flow Enforcement Technology (CET) or AMD Shadow Stacks. [Microsoft, hardware DEP](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/determine-hardware-dep-available) · [Microsoft, hardware-enforced stack protection](https://learn.microsoft.com/en-us/windows/security/hardware-security/hardware-enforced-stack-protection)

## Virtualization-based security

CPU virtualization extensions support a hypervisor that can control guest execution. Second-level address translation gives the hypervisor an additional mapping between guest physical and machine physical memory. Intel Extended Page Tables (EPT) and AMD Nested Page Tables (NPT) provide this functionality. Device-side remapping is a separate boundary implemented by an [IOMMU](pcie-dma-iommu.md). [Microsoft, VBS platform requirements](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs) · [Microsoft, Hyper-V hardware capabilities](https://learn.microsoft.com/en-us/troubleshoot/windows-server/virtualization/bios-update-for-hyper-v)

Virtualization-based security (VBS) uses the Windows hypervisor and virtualization hardware to isolate security services. The ordinary Windows kernel runs at virtual trust level 0 (VTL0), and isolated VBS services run at the higher VTL1. Memory integrity, also called hypervisor-protected code integrity (HVCI), uses the protected environment for kernel code-integrity decisions and constrains writable and executable kernel pages. A system using these Windows security features can have a running hypervisor in its ordinary configuration. [Microsoft, VBS](https://learn.microsoft.com/en-us/windows/security/hardware-security/virtualization-based-security) · [Microsoft, OEM guidance on VBS and HVCI](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs)

## Repository applicability

**Unknown for EAC-EOS.** Instruction-like bytes in a historical scan require instruction boundaries, executable context and a supported control-flow interpretation before they can establish an operation. A confirmed instruction can serve several purposes, including ordinary feature discovery. A product policy additionally requires evidence of the consuming decision. See the [historical hardware chapter](../04_DMA_HWID_and_Hardware_Telemetry.md), the [evidence register](../14-evidence-register/README.md) and [Windows platform security](windows-platform-security.md).

*Revision history · 2026-12-03 — Initial platform reference.*
