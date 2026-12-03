# Hardware identity

## Identifiers describe different things

| Identifier or evidence | What it can establish |
| --- | --- |
| PCI or USB hardware ID | Bus-reported attributes used for driver matching, often shared by devices of the same type. [Microsoft, hardware IDs](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hardware-ids) |
| Windows device instance ID | A device node on a particular system, using enumerator and device information to distinguish installed instances. [Microsoft, device identification strings](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/device-identification-strings) |
| SMBIOS model, serial number or UUID | Firmware-supplied system inventory fields with distinct intended scopes. [Microsoft, SMBIOS fields](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/smbios) |
| Attestation key and verified quote | Key-backed evidence of selected measurements under the verifier's trust and freshness model. [Microsoft, how Windows uses the TPM](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm) |
| Trusted platform certificate | An issuer's signed assertion binding platform attributes or a configuration to one or more roots of trust, subject to the certificate profile and verifier trust. [Trusted Computing Group, Platform Certificate Profile](https://www.trustedcomputinggroup.org/resources/documents/tcg-platform-certificate-profile) |

An integrity assessment should record an identifier's producer, intended scope, expected stability after repair or re-enumeration, and how the collector validated it. A hash can make a set of fields easier to compare. Its strength as evidence still depends on the provenance of those fields. [Microsoft, device identification strings](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/device-identification-strings) · [Microsoft, SMBIOS and hardware targeting](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/smbios)

## Repository applicability

**Unknown for EAC-EOS.** The historical notes propose a composite hardware fingerprint. To verify one for a particular build, establish the origin of each claimed field and follow it to the consumer that gives it meaning. Identifier discovery, fingerprint construction and policy decisions require separate evidence. See [historical hardware research](../04_DMA_HWID_and_Hardware_Telemetry.md), [PCIe and DMA](pcie-dma-iommu.md), [USB and HID](usb-hid.md) and the [evidence register](../14-evidence-register/README.md).

*Revision history · 2026-12-03 — Initial platform reference.*
