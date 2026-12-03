# Security mechanisms

The chapters cover directly observed release and diagnostic behavior, public Epic policy and its integration model, and the Windows driver trust boundary. Each chapter states applicability and ties claims to the [evidence register](../14-evidence-register/README.md).

- [Runtime distribution and cache identity](runtime-integrity/README.md)
- [Fortnite platform eligibility and boot validation](platform-integrity/README.md)
- [Windows kernel code integrity](driver-integrity/README.md)
- [Local lifecycle diagnostics](telemetry/README.md)
- [Public protected-session coordination](session-integrity/README.md)

## Topics with insufficient product evidence

| Topic | What the available evidence supports |
| --- | --- |
| Memory, process and thread integrity | Epic publicly describes kernel-level protection in Fortnite. The local driver establishes a native image. Individual inspection and enforcement behavior remains unresolved. |
| Filesystem and registry security | A static Filter Manager dependency and Windows service-management imports identify Windows interfaces. They do not identify active callback registration or protected resources. |
| Input and hardware identity | Hardware concepts and product platform eligibility are documented separately. The local artifacts do not establish collection scope or device-specific enforcement. |
| Remote telemetry and private policy | The corpus supports local diagnostic reporting and a public game message boundary. Collector, payload and policy details remain unverified. |

See [hardware architecture](../07-hardware-architecture/README.md) and [research limitations](../15-research-limitations/README.md).
