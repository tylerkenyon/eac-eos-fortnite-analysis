# 02. Driver Obfuscation, `r12` Context Cage, and Devirtualization

> **Scope:** Deep binary anatomy of [EasyAntiCheat_EOS.sys](file:///T:/EAC%20Reversal/01_Service_and_Driver/EasyAntiCheat_EOS.sys) (`39,930,520` B, v3.2.0, `Core.pdb`) and [easyanticheat_x64.unpacked.dll](file:///T:/EAC%20Reversal/Analysis/Unpacked_EAC/easyanticheat_x64.unpacked.dll) (`32,524,216` B), detailing the custom `r12` context cage, Image B split, SplitMix64 API hashing, and automated devirtualization pipeline.

---

## 1. PE Architecture: Not Packed, Custom-Caged

Contrary to older EAC builds that used VMProtect or Themida, `EasyAntiCheat_EOS.sys` is **plaintext on disk** with **zero** third-party packer sections. It is compiled with Clang/LLD (`LLD PDB.`, `Core.pdb`) and protected by an in-house **dual-image + `r12` context-cage** obfuscator:

| Section | Virtual Address | Virtual Size | Role |
| :--- | :--- | :--- | :--- |
| `.text` | `0x140001000` | `0x26aee4` | 1,503 `.pdata` native functions; 201 CFF-flattened (`>= 0x600` B); 11,772 cage entry bridges. |
| `.rdata` | `0x14026c000` | `0x0a1000` | 45-tag module manifest (`0x1402fe990`), two `ECS1` ECDSA-P256 public keys (`0x1402eaff0`, `0x1402fec70`), kernel path strings. |
| `.data` | `0x14030d000` | `0x064000` | Runtime-initialized API pointer tables (`0x140307fe0`, `0x140304298`), encrypted telemetry state. |
| `.pdata` | `0x140371000` | `0x008000` | Exception/unwind tables covering both `.text` and Image B. |
| **Section 7 (unnamed)** | `0x140379000` | `0x22d9000` (~34.8 MiB) | **Image B** (`0x140379313..0x14046666d`, 4,041 `.pdata` funcs) + `save_ctx` (`0x140379005`) + `restore_ctx` (`0x14037912d`) + 11,291 VM->native gates + obfuscated handlers. |

Notably, the **Import Address Table** contains only **one** dummy import: `FLTMGR.SYS!FltRegisterFilter` (0 code xrefs; used solely to force Windows to load `FLTMGR.SYS` before `EasyAntiCheat_EOS.sys`).

---

## 2. The `r12` Context Cage Execution Model

Both `EasyAntiCheat_EOS.sys` and `easyanticheat_x64.unpacked.dll` share the exact same `r12` context-cage architecture. Instead of using the standard x64 stack frame for registers during protected execution, every register (GPRs + `RFLAGS` + `XMM0..XMM15`) is serialized into a `0x1c0`-byte context buffer pointed to by **`r12`**.

```mermaid
flowchart TD
    A["Native .text Caller (e.g. DriverEntry 0x14026aeb8)"] -->|"jmp 0x140449896"| B["Cage Entry Bridge (11,772x in .sys)"]
    B -->|"lea rsp, [rsp - 0x1c0]; call save_ctx (0x140379005)"| C["save_ctx: Serialize RFLAGS, RAX..R15, XMM0..15 onto stack"]
    C -->|"lea r12, [rsp + 8]; ret"| D["Protected Cage Execution (Section 7 / Image B)"]
    D -->|"Read/Write virtual regs via [r12 + offset]"| E{"Needs Native Kernel API?"}
    E -->|"No: Continue Handler Chain"| D
    E -->|"Yes: VM->Native Call Gate (11,291x)"| F["mov rsp, r12; call restore_ctx (0x14037912d)"]
    F -->|"lea rsp, [rsp + 0x1c0]; call qword ptr [rsp + 8]"| G["Execute Native Kernel / .text Function"]
    G -->|"Return"| H["lea rsp, [rsp - 0x1c0]; call save_ctx"]
    H -->|"Re-enter Cage"| D
```

### 2.1 `r12` Context Frame Layout (`0x1c0` Bytes)

Disassembly of `save_ctx` (`0x140379005`) and `restore_ctx` (`0x14037912d`) in [devirt_lift.py](file:///T:/EAC%20Reversal/Analysis/devirt_lift.py) and [deep_driver_and_sdk.py](file:///T:/EAC%20Reversal/Analysis/deep_driver_and_sdk.py) maps the exact slot offsets relative to `r12`:

| Offset from `r12` | Register(s) | Offset from `r12` | Register(s) |
| :--- | :--- | :--- | :--- |
| `+0x08` | `RFLAGS` (clobbered by `XMM13` at `+0x10`) | `+0x100` / `+0x108` | `RSI` / `XMM2` |
| `+0x18` | `RAX` (via `rsp+0x20` before `lea r12, [rsp+8]`) | `+0x118` | `XMM11` |
| `+0x28` | `XMM1` | `+0x128` | `R12` (original) |
| `+0x38` / `+0x40` | `R14` / `XMM0` | `+0x130` / `+0x138` | `RBP` / `XMM5` |
| `+0x50` / `+0x58` | `R8` / `XMM15` | `+0x148` / `+0x150` | `RDX` / `RDI` |
| `+0x70` / `+0x78` | `R10` / `XMM7` | `+0x158` / `+0x160` | `RBX` / `R15` |
| `+0x88` / `+0x98` | `XMM4` / `R11` | `+0x168` | `RCX` |
| `+0xa0` / `+0xa8` | `R13` / `R9` | `+0x170` / `+0x180` | `XMM14` / `XMM12` |
| `+0xb0..+0xf0` | `XMM9`, `XMM10`, `XMM8`, `XMM6`, `XMM3` | `+0x190` | Original `RSP` (`rsp + 0x1d0`) / Cage Dispatch Target |

### 2.2 Usermode `easyanticheat_x64.unpacked.dll` Cage Variant

In [easyanticheat_x64.unpacked.dll](file:///T:/EAC%20Reversal/Analysis/Unpacked_EAC/easyanticheat_x64.unpacked.dll), exports `a`, `b`, `c`, and `e` (at RVAs `0xc56a7`, `0xc5702`, `0xc572e`, `0xc575a`) immediately `jmp` into the unnamed section (`0x181e99000+`), store a 64-bit handler key into `[r12 + 0x190]`, add `[r12 + 0x128]` (image base), and `jmp rax`. The prologue at `0x181e99011` dynamically shifts the `0x190`-byte `r12` frame up or down the stack using `movups xmm0, [r12 + rcx]`.

---

## 3. Control-Flow Flattening & SplitMix64 API Resolution

### 3.1 Control-Flow Flattening (CFF)

Across `.text`, [extract_tables.py](file:///T:/EAC%20Reversal/Analysis/extract_tables.py) identified **201 heavily flattened functions** `>= 0x600` bytes (largest: `0x1400ac8b7` at `0x500a` bytes). Inside these functions (e.g., `0x1401fd1ae`), state variables are mixed using **SplitMix64** (`0xbf58476d1ce4e5b9`, appearing **1,174 times** across the binary) before indirect jumps.

### 3.2 Dynamic Kernel API Resolver (`0x1401bf566`)

All 26 direct `.text` calls to `0x1401bf566` resolve kernel imports without touching an IAT:

1. **Caller setup** (e.g. `0x140019dc9`):
   - `rcx` = 64-bit API hash/seed (e.g., `0xc763c90932dc2abd`).
   - `rdx` = `.data` pointer cell (e.g., `[0x14031c689]`).
   - `r8` = `.data` cookie/table value (e.g., `[0x14031c681]`).
2. **Inside `0x1401bf566`**:
   - Mixes `rcx` with `0xbf58476d1ce4e5b9` (`imul`, `shr 0x20`, `shr cl`, `xor`).
   - Indexes `.data` table `[0x140307fe0]` and invokes runtime-populated helper `[0x140304298]`.
   - Returns an **obfuscated function pointer** in `rax`.
3. **Caller unmasking**:
   - `movabs rcx, <per-site-mul>; imul rcx, rax; movabs rax, <per-site-xor>; xor rax, rcx; call rax`.
   - Because each call site has unique 64-bit `mul`/`xor` constants, static pointer dumping is defeated unless emulated!

---

## 4. Devirtualization & Lifting Pipeline

To devirtualize `EasyAntiCheat_EOS.sys` handlers without manual tracing:

1. **Snapshot `.data` Post-Init:** Use [fast_trace.py](file:///T:/EAC%20Reversal/Analysis/fast_trace.py) (Unicorn Engine) to execute `DriverEntry` (`0x14026aeb8`) through the `.data` initializers (`0x1400c54e0`, `0x140165ea0`, `0x14021765f`) and dump initialized `.data` tables (`0x140307fe0`, `0x140304298`).
2. **Resolve All 26+ API Sites:** Emulate `0x1401bf566` + the caller's 4-instruction unmasking block against the initialized `.data` snapshot + `ntoskrnl.exe` export table (`resolve_apis.py` indexed 8,818 exports).
3. **Slice `r12` Cage Blocks:** For any handler in Section 7, treat `r12 + offset` as virtual registers, run dead-store elimination / constant propagation (or lift to VTIL via `T:\EAC Reversal\Tools\Online_Tools\VTIL-Core`), and collapse `save_ctx`/`restore_ctx` boundaries into standard x64 `call` nodes.
