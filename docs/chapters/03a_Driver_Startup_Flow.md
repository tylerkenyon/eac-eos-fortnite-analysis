# 03a — Driver startup, handoff and return status

The original AMD64 `EasyAntiCheat_EOS.sys` 3.2.0.0 has a small wrapper at its PE entry. Following the two immediate callees separates a Windows security-cookie helper from the first outbound branch into the larger executable body. This chapter records the decoded boundary on the original image and tests its byte identity against the local derivative. See the [driver image comparison](02_Driver_Image_and_Derivative.md) for section numbering and build hashes.

## 1. PE entry, frame and caller state

The 44-byte runtime-function record starts exactly at `AddressOfEntryPoint`. Its unwind record is version 2 and encodes a 10-byte prologue, the `RBX` save, `RDI` push and 32-byte stack allocation. These operations independently agree with the decoded prologue. The entry wrapper saves the incoming `RDX` in `RBX` and `RCX` in `RDI` before its first call. On the returning path it restores those argument values into `RDX` and `RCX` before its second call. The epilogue restores the stack and preserved registers without writing the scalar return register. The byte following the decoded return is `int3` and has no fall-through from that return.

| State at the boundary | Static observation | ABI meaning |
| --- | --- | --- |
| Incoming `RCX` and `RDX` | Copied to nonvolatile registers and restored after the first call | Under Windows `DriverEntry`, these are the driver object and registry path arguments. The wrapper bytes demonstrate preservation of the register values. |
| Stack and preserved registers | Decoded prologue and unwind operations agree on the saves and allocation | Windows can use the unwind metadata for this frame. The separate helper and jump have their own address ranges. |
| Value after second call | No scalar-register write between call return and wrapper return | The wrapper propagates the downstream result. The kernel-run value and the initialization outcome are unobserved. |

The preserved values and return carrier follow the Microsoft x64 calling convention. The kernel entry contract defines those parameters and the `NTSTATUS` result. A load, an initialization return and later callback activity each have their own evidence. [Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170) · [Microsoft DriverEntry return values](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/driverentry-return-values).

```mermaid
flowchart TD
    A["Original PE entry and 44-byte runtime-function record"] --> B["Save incoming argument values; establish frame"]
    B --> C["Call security-cookie helper"]
    C -->|"normal return"| D["Restore both incoming arguments"]
    C -->|"loader cookie failure"| F["Windows fast fail"]
    D --> E["Call product-body handoff"]
    E -->|"if downstream call returns"| R["Restore stack and preserved registers"]
    R --> S["Return downstream scalar result"]
```

## 2. Identify the first callee from PE data and the branch

The original PE has a 320-byte Load Configuration Directory with a nonzero `SecurityCookie` field. Resolve the first callee's initial RIP-relative load and its operand address equals the load-config cookie pointer. The data reference lands in `.data`. On its returning path the helper complements the loaded value and writes it to the next qword in the same section. The alternate branch sets the fast-fail argument and invokes the x64 fast-fail interrupt. Its reason is **6**, which Microsoft documents as failure to initialize the driver stack security cookie. The metadata reference and failure reason establish the Windows startup-scaffolding interpretation. A compiler security-cookie helper and anti-cheat policy operate at different layers.

```mermaid
flowchart LR
    LC["PE load config SecurityCookie pointer"] -->|"same address"| A["Helper's RIP-relative load from .data"]
    A --> C{"Loader cookie validation"}
    C -->|"returning path"| N["Write complement to adjacent .data slot"]
    N --> O["Return to entry wrapper"]
    C -->|"failure branch"| F["Fast fail 6, loader stack-cookie initialization"]
```

The helper's cookie reference establishes its local purpose without relying on a symbol name or a toolchain signature. No bugcheck report is attached to the sampled session. [Microsoft `/GS` initialization](https://learn.microsoft.com/en-us/cpp/build/reference/gs-buffer-security-check?view=msvc-170) · [Microsoft fast-fail intrinsic](https://learn.microsoft.com/en-us/cpp/intrinsics/fastfail?view=msvc-170) · [Microsoft bugcheck 0x139 reasons](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x139--kernel-security-check-failure).

## 3. Trace the second callee across the section boundary

The second call in the wrapper enters `.text` at a five-byte direct jump. Because the jump does not push a return address, the branch transfers control to the target using the call frame already set up by the wrapper. Its destination is the large unnamed executable section at section ordinal 8, counted from one. At that destination the first decoded instruction changes `RSP` using an address expression based on `RSP`. The next instruction calls another address in ordinal 8. The five-byte jump, its landing and the next call target lack covering exception-directory rows. They are observed branch destinations, illustrating why an unwind-range inventory cannot recover all entry-side edges. This establishes an inter-section handoff. The reported wrapper return remains conditional on downstream control eventually returning.

```mermaid
flowchart LR
    E["Entry wrapper in .text"] -->|"direct call"| J["Jump-only boundary in .text"]
    J -->|"direct jump, no additional call frame"| L["Landing in unnamed executable section 8"]
    L --> A["Initial stack adjustment"]
    A -->|"direct call"| B["Further routine in section 8"]
```

## 4. Derivative parity and reproduction

| Original window compared with derivative at same RVA | Identical bytes | Original section | Covering exception row at start |
| --- | ---: | --- | --- |
| PE entry record | 44 of 44 | `.text` | Yes |
| First helper, including fail-fast branch | 47 of 47 | `.text` | No |
| Second callee's direct jump | 5 of 5 | `.text` | No |
| First bytes at inter-section landing | 32 of 32 | Ordinal 8 | No |

There are no non-padding base-relocation entries inside those four measured windows. Although ordinal 8 contains all 123,165 byte changes found by the full-file comparison, the 32-byte landing window still matches. Treat that check as local parity for the measured startup prefix. The original is the controlling artifact for any further control-flow claim. See [driver image and derivative](02_Driver_Image_and_Derivative.md).

**Reproduce.** With pefile 2024.8.26 and Capstone 5.0.7, parse the original image's entry RVA, load configuration, base-relocation records and AMD64 exception directory. Decode the 44-byte entry record and follow the two immediate call destinations. For the first helper, calculate the RIP-relative operand address using instruction end plus displacement and compare it with `SecurityCookie`. For the second helper, use the direct jump target to assign the landing to its section, then decode through the first call. Compare the four windows at corresponding RVAs in the derivative. [Original driver](../../samples/01_Service_and_Driver/EasyAntiCheat_EOS.sys) · [Derived image](../../samples/Unpacked_EAC/EasyAntiCheat_EOS.deobf.sys).

Continue to [kernel integration and callback ownership](03_Kernel_Integration.md) for the Windows I/O boundary and [setup and Windows boundaries](01_Boot_Service_and_Windows_Boundaries.md) for the separately observed launch and service-control records.
