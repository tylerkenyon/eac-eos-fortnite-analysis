# 04 — Hardware, Windows platform trust and attestation

The most specific local platform evidence comes from the shared x86 code family and from product diagnostic resources. Epic's Windows tournament policy supplies separate evidence of the required platform state. This chapter connects the three without assigning a verifier or private command to the November launch.

## 1. From PE import slot to TPM interface

All three local x86 service/setup images import the same five TBS functions. Searching `.text` for direct call operands to those five slots initially yielded zero hits. A second pass located an indirect jump thunk per slot, then located relative-call encodings whose computed target matched that thunk. Results repeat across service **1.5.9.0**, backup **1.5.8.0** and setup **1.5.3.0**.

| TBS import | Per image, IAT jump thunk | Per image, relative calls to thunk | Windows interface purpose |
| --- | ---: | ---: | --- |
| `Tbsi_Context_Create` | 1 | 1 | Create a Windows TBS context |
| `Tbsi_GetDeviceInfo` | 1 | 1 | Query the platform TPM through the TBS API |
| `Tbsip_Cancel_Commands` | 1 | 1 | Cancel queued commands associated with a context |
| `Tbsip_Context_Close` | 1 | 2 | Release a Windows TBS context |
| `Tbsip_Submit_Command` | 1 | 1 | Submit command bytes through TBS |

The x86 snapshot distinguishes an absolute indirect jump through an IAT slot from a relative call ending at that jump. This is stronger evidence than five import names alone. The counts describe candidate static edges obtained from section bytes. The caller, command type and startup-to-command reachability need additional evidence. The installed service version, backup version and game setup version may execute different branches despite the repeatable shape. [PE measurement](pe-measurements.json) · [Microsoft TPM Base Services](https://learn.microsoft.com/en-us/windows/win32/tbs/tpm-base-services-portal).

```mermaid
flowchart LR
    X["Relative call candidate in x86 .text"] -->|"matches destination address"| T["Import jump thunk"]
    T -->|"absolute IAT operand"| I["Named TBS import"]
    I -->|"Windows API contract"| W["Windows TBS service"]
    W -->|"platform relationship"| P["TPM"]
    P -. "no attributed report in capture" .-> V["Product verifier"]
```

## 2. Distinguish firmware policy, measurement and eligibility

Secure Boot makes an early boot decision about signed components; Measured Boot records the components that participated in startup. The TPM's PCR state provides a compact record of measurement order and values. A verifier can evaluate PCR values and measured boot evidence together. IOMMU protection addresses device access to memory and works on a different boundary. An attestation message and the machine's claim of passing eligibility remain separate outcomes.

Epic's 2025 support statement required TPM 2.0 and Secure Boot for Windows entrants to eligible account-level-350-plus tournaments. In February 2026 Epic expanded Secure Boot, TPM and IOMMU requirements to PC players across all tournaments from February 19. Its support page separately describes match removal when measured boot evidence cannot support Secure Boot verification or when PCRs mismatch. These pages report scope and symptoms. The local November game launch log identifies no tournament, Secure Boot outcome, measurement replay, or TPM payload. [Epic 2025 policy](https://www.epicgames.com/help/c-34254770/c-45529661/a17911497) · [Fortnite 2026 policy](https://www.fortnite.com/competitive/rules-guidelines/rules-library/new-fortnite-anti-cheat-pc-requirements-and-latest-legal-action?region=NAC) · [Epic validation support](https://www.epicgames.com/help/c-34254770/c-38015632/a17540496).

```mermaid
flowchart TD
    U["UEFI and early boot components"] -->|"platform authorization"| S["Secure Boot"]
    U -->|"platform measurement"| M["Measured Boot log and TPM PCRs"]
    M -->|"generic attestation architecture"| V["Verifier evaluates evidence"]
    D["DMA-capable hardware"] -->|"hardware and OS enforce translations"| I["IOMMU memory access boundary"]
    S -. "required by public tournament policy" .-> F["Fortnite PC tournament eligibility"]
    V -. "Epic describes validation failure symptoms" .-> F
    I -. "required by public tournament policy" .-> F
```

## 3. Defensive boundaries by device class

| Boundary | What the mechanism protects | What the capture warrants |
| --- | --- | --- |
| PCIe DMA / IOMMU | OS-configured address translations carve separate device-access domains and constrain accesses originating outside the CPU page tables. | Verified public IOMMU eligibility requirement. No local evidence ties an OS DMA-domain observation to one of the sampled functions. |
| Boot firmware / CPU | Firmware policy limits early executable components. CPU permission features and hypervisor memory isolation protect code and data after the OS starts. | Public boot validation is documented. Some bundled diagnostic names describe platform configuration. They do not establish active CPU or virtualization checks in a particular mode. |
| TPM / hardware-backed identity | Measurement and attestation can bind reported state to hardware-backed evidence under a verifier's trust model. | TBS thunk references and the published PCR failure symptom overlap at the architectural level. The exact command sequence and validation consumer remain unresolved. |
| USB / HID / GPU | Input devices and graphics engines cross different driver and OS boundaries. GPU command submission and device DMA may involve distinct isolation policies. | No local runtime record in this capture links input or graphics observations to an enforcement result. The SDK's ordinary and delay-loaded multimedia/graphics dependencies span a broader product library. |

The retained English resource includes messages for unavailable TPM 2.0, disabled IOMMU, disabled Secure Boot and missing measured boot. That is product diagnostic vocabulary. The presence of those fields alongside cross-platform errors is why UI evidence by itself is an unreliable way to assign platform checks to an image or scenario. [English localisation](../../samples/03_Game_EasyAntiCheat_Folder/Localization/en_us.cfg). The [hardware reference](../07-hardware-architecture/README.md) goes deeper on PCIe, USB, firmware, virtualization, TPM and GPU concepts. The [diagnostics chapter](06_Diagnostics_Integrity_and_Confidence.md) traces a narrower case all the way to a recorded message.
