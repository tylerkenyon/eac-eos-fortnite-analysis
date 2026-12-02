# `EasyAntiCheat_EOS.sys` — Unpacking, Devirtualization & Architecture Analysis

**Sample:** `T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.sys`  
**SHA-256:** `70b07d9fb1e9d8a1b2b3eba16a79b317e5a0131a08b923fca31dd0dfebf59c9f`  
**Size:** `39,930,520` bytes (~38.1 MiB)  
**PE Timestamp:** `2026-11-11 08:25:16 UTC`  
**Version:** `3.2.0` (`EasyAntiCheat Oy`, internal PDB string `Core.pdb`)  
**Entry Point:** `0x14026aeb8` (RVA `0x26aeb8`, at the end of `.text`)

---

## 1. Tools Collected in `T:\EAC Reversal\Tools\`

### Local Tools Copied
- `Earlier Native Unpacking\Unthemidator` / `Unthemidator Source` / `Unthemidator Windows` (`unthemidator.exe`)
- `Earlier Native Unpacking\VMP Lazy Unpack`
- `Reference_Devirtualizers\NoVmp` (VTIL-based VMProtect x64 static devirtualizer)
- `Reference_Devirtualizers\udevirt`

### Online Repositories Cloned (`Tools\Online_Tools\`)
- `all-about-eac` (`BishopTopG/all-about-eac`) — Kernel callbacks, IOCTLs, crypto, and native resolver census
- `fortnite-ac-reversal` (`jhon2f/fortnite-ac-reversal`) — Byte-level EAC-EOS driver & protocol teardown
- `EAC-Extractor-Utility` (`lguilhermee/EAC-Extractor-Utility`) — Decrypts/extracts `easyanticheat_x64.eac` payloads
- `VTIL-Core` (`vtil-project/VTIL-Core`) — Intermediate representation & optimizer for VM devirtualization

---

## 2. PE Layout & Why Standard Unpackers Don't Apply

`EasyAntiCheat_EOS.sys` is **not** packed with Themida or standard VMProtect (so `Unthemidator` / `NoVmp` do not apply directly). All executable sections are already plaintext on disk, protected instead by **a custom context-switching state machine ("the cage"), MBA arithmetic obfuscation, control-flow flattening, and hash-dispatched API resolution**:

| Section | RVA | Virtual Size | Entropy | Contents |
| :--- | :--- | :--- | :--- | :--- |
| `.text` | `0x00001000` | `0x00269ee4` | `6.75` | `1,503` `.pdata` functions (MSVC native code, flattened dispatchers, API resolvers) + uncovered glue islands; `DriverEntry` at `0x26aeb8` |
| `.rdata` | `0x0026b000` | `0x000a7924` | `6.03` | Single import `FLTMGR.SYS!FltRegisterFilter` (load-order hint, 0 xrefs), `Core.pdb` string, policy/cert strings |
| `.data` | `0x00313000` | `0x00050d00` | `3.36` | Security cookie (`0x313188`), `.data` resolver pointer tables (`0x317fe0`, `0x318008`, `0x31b5b0`) |
| *(unnamed)* | `0x00364000` | `0x00007be4` | `0.00` | Zero-filled section |
| `.rsrc` | `0x0036c000` | `0x00000330` | `2.75` | Version resource (`3.2.0`) |
| `.reloc` | `0x0036d000` | `0x00003228` | `5.40` | Base relocations |
| *(unnamed)* | `0x00371000` | `0x00007a00` | `6.47` | `~31 KB` executable trampoline/cage helper section |
| *(unnamed)* | `0x00379000` | `0x022d9000` | `6.68` | **~34.8 MiB monster section:** `4,041` `.pdata` functions ("Image B", `0x379313..0x46666d`) + `11,772` cage entry bridges + `11,291` native call gates + MBA-obfuscated state-machine handlers (`0x467000..0x2652000`) |
| `.pdata` | `0x02652000` | `0x00011000` | `6.57` | `5,545` `RUNTIME_FUNCTION` entries (`1,503` in `.text`, `4,041` in Section 7) |

---

## 3. Custom Devirtualization & Dynamic Trace Findings

Using `Analysis\analyze_driver.py` and `Analysis\fast_trace.py` (Unicorn x86-64 emulation of `DriverEntry` from `0x14026aeb8`):

### A. Entry & Context-Save Frame (`r12`)
1. `0x14026aeb8` (`DriverEntry`) saves `(DriverObject, RegistryPath)`, calls `__security_init_cookie` (`0x14026ae88`), and calls `0x1401fd1a9`.
2. `0x1401fd1a9` jumps to `0x140449896`, which allocates a `0x1c0`-byte context frame (`lea rsp, [rsp - 0x1c0]`) and calls `0x140379005` (`save_ctx`) to spill all GPRs, `XMM0`–`XMM15`, and `RFLAGS`, anchoring `r12 = rsp + 8`.
3. Transitions back to native `.text` helpers use **call gates** (`lea rsp, [rsp + 0x1c0]; call qword ptr [rsp + 8]`, `11,291` sites) and re-enter the state machine via **entry bridges** (`11,772` sites).

### B. Traced Initialization Sequence (`DriverEntry`)
Emulating `DriverEntry` with Unicorn (with `GS` security cookie patched and `KUSER_SHARED_DATA` mapped) revealed the exact startup sequence before returning `NTSTATUS = 0xC0000424` (due to unpopulated kernel environment/ntoskrnl):
1. `0x1400c54e0`, `0x140165ea0`, `0x14021765f` — Initialize `.data` function/hash tables at `0x140317xxx` and `0x14031bxxx`.
2. `0x14092c398..0x14092e6ba` (Section 7) — **Self-integrity hash loop** (~1,029,000 basic blocks) reading `.text` sequentially (`0x140001000+`) using MBA-obfuscated arithmetic.
3. `0x1401ff686` -> `0x140098ff2` -> `0x140171203` — Hash-based kernel routine lookup & environment validation, returning `0xC0000424` when kernel structures are absent.

### C. Hash-Dispatched API Resolver (`0x1401bf566`)
- `26` call sites in `.text` invoke `0x1401bf566` with a 64-bit hash in `rcx` (e.g. `0xc763c90932dc2abd`, `0x183c4f896b41819a`).
- The binary contains **`1,174` occurrences** of the SplitMix64 constant `0xbf58476d1ce4e5b9`, used to mix hashes and index into `.data` pointer tables (`0x307fe0`, `0x304298`).

### D. Flattened Command / Policy Dispatchers
- `201` functions in `.text` are `>= 0x600` bytes (e.g., `0x1400ac8b7` size `0x500a`, `0x1401d2c78` size `0x47d9`, `0x140136721` size `0x3ffe`), matching the flattened switch/feature-flag dispatcher architecture documented in `fortnite-ac-reversal/docs/02-kernel-driver.md`.

---

## 4. Analysis Scripts Created (`T:\EAC Reversal\Analysis\`)
- `analyze_driver.py` — Parses `.pdata` split, `.text` -> Section 7 transitions, cage entry bridges (`11,772`), and VM->native call gates (`11,291`).
- `devirt_trace.py` — Instruction-level Unicorn tracer with `rdtsc`/`cpuid` handling and call-gate logging.
- `fast_trace.py` — High-speed block-level Unicorn tracer for tracing `DriverEntry` past the `.text` integrity loop.
