"""
devirt_trace.py - Trace and deobfuscate EasyAntiCheat_EOS.sys protected state machine
using Unicorn + Capstone, folding MBA/opaque constants and logging all native call gates.
"""
import pefile
from unicorn import *
from unicorn.x86_const import *
from capstone import *

DRV_PATH = r"T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.sys"

def main():
    pe = pefile.PE(DRV_PATH, fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    img_size = (len(img) + 0xfff) & ~0xfff

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(base, img_size)
    mu.mem_write(base, img)

    # Map KUSER_SHARED_DATA (0xFFFFF78000000000) and also trace any unmapped read
    mu.mem_map(0xFFFFF78000000000, 0x1000)
    mu.mem_write(0xFFFFF78000000000 + 0x14, (0x123456789abcdef0).to_bytes(8, "little"))

    STACK = 0x70000000
    mu.mem_map(STACK, 0x100000)
    mu.reg_write(UC_X86_REG_RSP, STACK + 0x80000)

    DRV_OBJ = 0x80000000
    REG_PATH = 0x80010000
    mu.mem_map(DRV_OBJ, 0x20000)
    mu.mem_write(REG_PATH, b"\x10\x00\x20\x00\x00\x00\x00\x00" + (REG_PATH + 0x20).to_bytes(8, "little"))
    mu.mem_write(REG_PATH + 0x20, "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\EasyAntiCheat_EOS".encode("utf-16le"))

    mu.reg_write(UC_X86_REG_RCX, DRV_OBJ)
    mu.reg_write(UC_X86_REG_RDX, REG_PATH)

    # Push sentinel return address
    rsp = mu.reg_read(UC_X86_REG_RSP) - 8
    mu.mem_write(rsp, (0xdeadbeefdeadbeef).to_bytes(8, "little"))
    mu.reg_write(UC_X86_REG_RSP, rsp)

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    steps = 0

    def hook_code(uc, address, size, user_data):
        nonlocal steps
        steps += 1
        code = uc.mem_read(address, size)
        for insn in md.disasm(code, address):
            if insn.mnemonic in ("rdtsc", "rdtscp"):
                uc.reg_write(UC_X86_REG_RAX, 0x11223344)
                uc.reg_write(UC_X86_REG_RDX, 0x55)
                uc.reg_write(UC_X86_REG_RIP, address + size)
            elif insn.mnemonic == "call" and insn.op_str == "qword ptr [rsp + 8]":
                rsp_val = uc.reg_read(UC_X86_REG_RSP)
                target = int.from_bytes(uc.mem_read(rsp_val + 8, 8), "little")
                rcx = uc.reg_read(UC_X86_REG_RCX)
                rdx = uc.reg_read(UC_X86_REG_RDX)
                r8 = uc.reg_read(UC_X86_REG_R8)
                r9 = uc.reg_read(UC_X86_REG_R9)
                print(f"[step {steps:6d}] VM->NATIVE CALL GATE @ 0x{address:x} -> target=0x{target:x} "
                      f"(rcx=0x{rcx:x}, rdx=0x{rdx:x}, r8=0x{r8:x}, r9=0x{r9:x})")
            elif insn.mnemonic == "jmp" and not insn.op_str.startswith("0x"):
                if insn.op_str == "rax":
                    tgt = uc.reg_read(UC_X86_REG_RAX)
                elif insn.op_str == "rbx":
                    tgt = uc.reg_read(UC_X86_REG_RBX)
                else:
                    tgt = 0
                if tgt and (tgt < base or tgt >= base + len(img)):
                    print(f"[step {steps:6d}] EXTERNAL JMP @ 0x{address:x} -> 0x{tgt:x}")

    def hook_mem(uc, access, address, size, value, user_data):
        rip = uc.reg_read(UC_X86_REG_RIP)
        print(f"[!] Unmapped mem access @ 0x{address:x} (access={access}, size={size}) at RIP=0x{rip:x}")
        # Check if it's an unmapped page near KUSER_SHARED_DATA or GS/PCR
        return False

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, hook_mem)

    ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    try:
        mu.emu_start(ep, 0xdeadbeefdeadbeef, count=50000)
    except Exception as e:
        print(f"Stopped at step {steps}: {e} | RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")

if __name__ == "__main__":
    main()
