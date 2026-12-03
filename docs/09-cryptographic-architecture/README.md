# Cryptographic architecture

The capture provides evidence for several layers of identity and integrity. Each layer has a distinct object and verifier.

| Object | Direct observation | Interpretation |
| --- | --- | --- |
| Original and derived PE files | Several PE files have a nonzero Certificate Table field. | A table entry is format metadata. A patched image can preserve the original table bytes. Trust validation is a separate operation. |
| Title certificate | `base.cer` parses as X.509 with a `prod-fn` subject, an Epic-named integrity intermediate issuer and RSA-related algorithm identifiers. | Certificate fields describe an asserted identity and signature algorithm. Consumer, trust chain and protected object require separate evidence. |
| Runtime cache | The file digest matches the SHA-1 in the sidecar. The sidecar also has an ETag. | A digest match checks consistency with the sidecar. Authenticity requires a trusted binding to an expected digest or a validated signature. An ETag is an HTTP validator, with no algorithm implied by its syntax. |
| Reported CDN transfer | The log shows an HTTPS URL and HTTP status. | This records distribution activity. It does not establish the negotiated suite, trust chain, pinning policy or match-session encryption. |

The adjacent `base.bin` and `runtime.conf` are inventoried as opaque files. Their presence alongside the certificate motivates a package-trust hypothesis. No validation here identifies their format or a verified relationship. Similarly, the service's TBS imports show interface availability. Attestation requires evidence of measurements, a verifier and how the report is bound to a decision.

See [E03](../14-evidence-register/README.md#e03), [E06](../14-evidence-register/README.md#e06), [E10](../14-evidence-register/README.md#e10), [E14](../14-evidence-register/README.md#e14), and the [platform trust chapter](../07-hardware-architecture/README.md). The platform definitions come from [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [RFC 5280](https://www.rfc-editor.org/info/rfc5280/), [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#name-etag) and [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446).
