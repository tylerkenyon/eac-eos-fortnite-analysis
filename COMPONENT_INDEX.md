# Component index

The [numbered PE and code analysis chapters](docs/chapters/README.md) provide the deeper local image analysis. Use this index to find the component summaries and build identities.

| Artifact or role | Local identity | Reference |
| --- | --- | --- |
| Native Windows driver | AMD64, 3.2.0.0 fixed file version | [Kernel driver](docs/03-kernel-components/README.md) |
| EAC Windows service | x86, 1.5.9.0 and 1.5.8.0 backup | [Windows service](docs/04-user-mode-components/windows-service.md) |
| EAC setup helper | x86, 1.5.3.0 | [Setup helper](docs/04-user-mode-components/service-setup.md) |
| Fortnite launch images | AMD64 bootstrapper, launcher and protected wrapper. Only the wrapper shows fixed version 2.0.0.0. | [Protected launcher](docs/04-user-mode-components/protected-bootstrapper.md), [Fortnite integration](docs/11-fortnite-integration/README.md) |
| Delivered x64 runtime and derivative | Cached package and derived x64 PE. Fixed file version absent from the derivative. | [Client module](docs/04-user-mode-components/client-module.md) |
| EOS SDK | AMD64, 1.20.4310.0, Fortnite-labelled resource | [SDK](docs/05-eos-sdk/README.md) |
| Main game executable | Configuration and log name the file. The image is outside the baseline. | [Fortnite integration](docs/11-fortnite-integration/README.md) |

See the [system architecture](docs/02-system-architecture/README.md), [lifecycle](docs/10-component-lifecycle/README.md) and [PE observation table](docs/13-artifact-analysis/pe-observations.md).
