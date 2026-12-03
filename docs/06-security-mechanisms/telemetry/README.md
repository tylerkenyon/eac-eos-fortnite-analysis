# Local lifecycle diagnostics

## Overview and security objective

Expose acquisition, setup and game-launch outcomes for troubleshooting and historical reconstruction.

## Components and architectural context

The EAC setup producer records operations and elevation state. The bootstrapper records configuration, download and game-window lifecycle events.

## Operating principles

The launch log gains an absolute UTC anchor from its open record. Subsequent entries report distinct status domains including HTTP response, bootstrapper result and process exit. The setup stream reports time of day with no date or validated cross-stream correlation.

## Platform concepts and relationships

Local logs can distinguish observation time, event source and result scope. Security telemetry needs an attributable producer, payload, transport and destination before researchers can claim delivery.

Diagnostics describe the [component lifecycle](../../10-component-lifecycle/README.md). The [communication chapter](../../08-communication-architecture/README.md) covers distribution and SDK messages separately.

## Evidence and build applicability

[E02](../../14-evidence-register/README.md#e02), [E04](../../14-evidence-register/README.md#e04) and [E11](../../14-evidence-register/README.md#e11). **Verified** for captured local records. **Unknown** for remote telemetry and enforcement policy.

Bootstrapper 2.0.0 in the 2026-11-18 Fortnite log. Setup version unknown for the captured operations.

## Research limitations

Neither log independently proves kernel initialization, telemetry upload, detector activation or match eligibility.

## Related documentation and references

[Version history](../../12-version-history/README.md) and [research limitations](../../15-research-limitations/README.md).

[Launcher log](../../../samples/04_Cached_Runtime_Module_prod-fn/anticheatlauncher.log) and [setup log](../../../samples/01_Service_and_Driver/service.log).

## Revision history

2026-12-03 — Initial evidence-scoped chapter.
