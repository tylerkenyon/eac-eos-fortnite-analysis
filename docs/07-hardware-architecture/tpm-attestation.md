# TPM and platform attestation

## Measurement and verification

A Trusted Platform Module (TPM) provides protected keys and platform configuration registers (PCRs). During Measured Boot, the firmware and boot software record selected events. A PCR extend incorporates the previous PCR value and an event digest, making the accumulated value sensitive to the order of events. The accompanying event log makes individual events interpretable. [Trusted Computing Group, TPM 2.0 Library](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification) · [Microsoft, how Windows uses the TPM](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm)

A verifier evaluates a TPM-signed quote of selected measurements together with the event log and evidence for the signing key. Replay of the log against the quoted register values checks consistency. A freshness challenge can bind the quote to the current request. The verifier then evaluates what was measured under its policy. Windows Measured Boot covers the initial boot state and its selected configuration. Subsequent activity requires a different source of assurance. [Trusted Computing Group, TPM 2.0 Library](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification) · [Microsoft, device health attestation](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/protect-high-value-assets-by-controlling-the-health-of-windows-10-based-devices) · [Microsoft, TPM measurements and remote attestation](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm)

```mermaid
flowchart LR
    B[Firmware and OS boot events] --> P[TPM PCRs]
    B --> L[Measured Boot event log]
    P --> Q[Signed TPM quote]
    Q --> V[Verifier]
    L --> V
    V --> E[Policy evaluation for measured state]
```

## Repository applicability

**Verified externally.** Epic's Fortnite tournament support describes Easy Anti-Cheat match-removal errors when validation reports missing Measured Boot evidence for Secure Boot or a PCR mismatch. This is a user-facing product observation. [Epic Games, Secure Boot validation errors](https://www.epicgames.com/help/c-34254770/c-38015632/a17540496)

**Unknown for the sampled EAC-EOS builds.** Build-level evidence is needed to establish where measurement information enters the product, which component checks it, and where the result is consumed. See [hardware identity](hardware-identity.md), [UEFI and firmware trust](uefi-secure-boot.md), [historical hardware research](../04_DMA_HWID_and_Hardware_Telemetry.md) and the [evidence register](../14-evidence-register/README.md).

*Revision history · 2026-12-03 — Initial platform reference.*
