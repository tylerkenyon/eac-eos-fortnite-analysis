# Windows kernel code integrity

## Overview and security objective

Constrain which executable code can load in kernel mode according to Windows signing policy.

## Components and architectural context

Windows code integrity is the platform boundary. The local EAC-EOS driver is an AMD64 native image with a PE Certificate Table entry. The derived driver retains the table size despite different file bytes.

## Operating principles

Windows evaluates signatures over a defined signed image representation under the applicable policy. An image certificate table and a locally calculated file digest answer different questions. Signed kernel code remains subject to the host's trust and code integrity configuration.

## Platform concepts and relationships

PE certificate-table size identifies a format structure. The signing decision can depend on an embedded or catalog signature, the trust chain and Windows policy.

The signing boundary applies when the operating system loads a driver. It is separate from any product-level runtime integrity check or match outcome.

## Evidence and build applicability

[E05](../../14-evidence-register/README.md#e05), [E09](../../14-evidence-register/README.md#e09). **Verified** for the native image and table field. Windows enforcement is primary-source platform background.

Local EAC-EOS driver version 3.2.0.0. Platform policy depends on OS version and configuration.

## Research limitations

The review measured file metadata and did not validate the images under an operating-system signing policy. EAC-specific driver inspection and active enforcement are unresolved.

## Related documentation and references

[Kernel driver](../../03-kernel-components/README.md) and [cryptographic architecture](../../09-cryptographic-architecture/README.md).

[Microsoft Kernel-mode code signing](https://learn.microsoft.com/en-us/windows/security/operating-system-security/driver-security/kernel-mode-code-signing-and-integrity) and [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

## Revision history

2026-12-03 — Initial evidence-scoped chapter.
