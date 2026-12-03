# UEFI and firmware trust

## Starting the chain of trust

Unified Extensible Firmware Interface (UEFI) defines the interface a platform exposes to the boot environment and operating system. Secure Boot is the UEFI policy for deciding which UEFI images may execute. The firmware image validation process consults an authorized signature database (`db`) and a forbidden database (`dbx`) that can revoke authorization. The platform and key-exchange keys govern who can update the policy stores. These distinctions matter when comparing two systems where Secure Boot is enabled and the enrolled policies differ. [UEFI Forum, UEFI 2.11 section 32](https://uefi.org/specs/UEFI/2.11/32_Secure_Boot_and_Driver_Signing.html) · [Microsoft, Windows Secure Boot key management](https://learn.microsoft.com/en-gb/windows-hardware/manufacture/desktop/windows-secure-boot-key-creation-and-management-guidance?view=windows-11)

Windows Trusted Boot continues verification into operating-system startup. The Windows bootloader checks the Windows kernel, and Windows verifies startup components including boot drivers. Early Launch Anti-Malware (ELAM) establishes an early driver-classification stage. Measured Boot runs a related recording process whose TPM-backed results can be evaluated separately. [Microsoft, securing the Windows boot process](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/secure-the-windows-10-boot-process) · [Microsoft, System Guard and hardware roots of trust](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-system-guard/how-hardware-based-root-of-trust-helps-protect-windows)

## Repository applicability

**Unknown for EAC-EOS.** Claims about inspecting firmware state, enforcing Secure Boot policy or consuming attested boot evidence each need their own build-specific support. The presence of certificate files in a product sample can motivate research into that product's trust configuration. The firmware's enrolled trust databases and policy take independent evidence. See [TPM and platform attestation](tpm-attestation.md), [Windows platform security](windows-platform-security.md) and the [evidence register](../14-evidence-register/README.md).

*Revision history · 2026-12-03 — Initial platform reference.*
