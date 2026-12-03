# Fortnite platform eligibility and boot validation

## Overview and security objective

Require selected platform protections for PC tournament entry and make boot-validation failures visible to players.

## Components and architectural context

Firmware applies Secure Boot policy, the platform TPM can record boot measurements, and the IOMMU constrains device DMA. Epic documents EAC-related tournament errors tied to measured boot or PCR validation.

## Operating principles

Secure Boot checks startup components against configured policy. Measured Boot records startup measurements, which a verifier may compare with a replay of the measured boot log. An IOMMU governs device memory access separately. The policy combines these guarantees for tournament eligibility.

## Platform concepts and relationships

Review [UEFI and Secure Boot](../../07-hardware-architecture/uefi-secure-boot.md), [TPM attestation](../../07-hardware-architecture/tpm-attestation.md) and [PCIe DMA](../../07-hardware-architecture/pcie-dma-iommu.md) for platform roles.

The service lists TBS imports, while the policy applies at the product and tournament level. The component that performs each check is unresolved.

## Evidence and build applicability

[E15](../../14-evidence-register/README.md#e15), [E16](../../14-evidence-register/README.md#e16), and [E06](../../14-evidence-register/README.md#e06). **Verified** as Epic's published scope and symptom descriptions. **Unknown** for implementation in the captured driver and service.

Epic expanded the requirements to all PC tournaments from 2026-02-19. Which policy applied during the local 2026-11-18 launch remains unknown.

## Research limitations

The local launcher and setup logs do not identify a tournament, verifier, attestation payload or verdict.

## Related documentation and references

[Fortnite integration](../../11-fortnite-integration/README.md) and [Windows platform security](../../07-hardware-architecture/windows-platform-security.md).

[Fortnite competitive announcement](https://www.fortnite.com/competitive/rules-guidelines/rules-library/new-fortnite-anti-cheat-pc-requirements-and-latest-legal-action?region=NAC) and [Epic boot-validation support](https://www.epicgames.com/help/c-34254770/c-38015632/a17540496).

## Revision history

2026-12-03 — Initial evidence-scoped chapter.
