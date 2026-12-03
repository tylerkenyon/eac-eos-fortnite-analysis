# Runtime distribution and cache identity

## Overview and security objective

Relate a delivered artifact to the expected title and a local recorded identity so investigations can distinguish payload bytes from publication metadata.

## Components and architectural context

The EAC bootstrapper records the deployed title and fetch. The local cache holds the outer runtime and a companion sidecar. The derived PE belongs to the later research workflow.

## Operating principles

The launch log records HTTPS distribution. The sidecar's expected SHA-1 matches the cache bytes. The observation shows local content consistency, with signature validation and acceptance logic as separate questions. Changed bytes, a new ETag and a new component build are three different observations.

## Platform concepts and relationships

HTTP validators describe representation identity in the scope of a resource. Cryptographic trust requires a validated signature or a trusted way to obtain an expected digest.

Runtime delivery precedes the reported in-game load. The [cryptographic architecture](../../09-cryptographic-architecture/README.md) describes title X.509 data separately from the cache sidecar.

## Evidence and build applicability

[E02](../../14-evidence-register/README.md#e02), [E03](../../14-evidence-register/README.md#e03) and [E08](../../14-evidence-register/README.md#e08). **Corroborated** for cache-to-sidecar consistency. **Unknown** for runtime acceptance checks.

Fortnite `prod-fn`, captured bootstrapper 2.0.0. The outer runtime has no exposed fixed version in the sidecar.

## Research limitations

The historic HTTP transaction has no independently captured body digest. The sidecar does not establish signer or chain trust.

## Related documentation and references

[Cached client module](../../04-user-mode-components/client-module.md) and [Fortnite integration](../../11-fortnite-integration/README.md).

[RFC 9110 ETag](https://www.rfc-editor.org/rfc/rfc9110.html#name-etag).

## Revision history

2026-12-03 — Initial evidence-scoped chapter.
