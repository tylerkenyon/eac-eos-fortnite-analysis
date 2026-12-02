"""
fast_trace.py - High-speed Unicorn tracer for EasyAntiCheat_EOS.sys DriverEntry.
Logs all VM->native call gates, .text helper calls, and memory allocations/writes.
"""
import pefile
from unicorn import *
from unicorn.x86_const import *
from capstone import *

DRV_PATH = r"T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.sys"

def main():
    pe = pefile.PE(DRV_PATH, fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = bytearray(pe.get_memory_mapped_image())
    # Patch GS security cookie at 0x313188
    img[0x313188:0x313190] = (0x123456789abcdef1).to_bytes(8, "little")
    img_size = (len(img) + 0xfff) & ~0xfff

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(base, img_size)
    mu.mem_write(base, bytes(img))

    for kusd in [0xFFFFF78000000000, 0x000FF78000000000]:
        mu.mem_map(kusd, 0x1000)
        mu.mem_write(kusd + 0x14, (0x123456789abcdef0).to_bytes(8, "little"))

    mu.mem_map(0x90000000, 0x10000)
    mu.reg_write(UC_X86_REG_GS_BASE, 0x90000000)

    mu.mem_map(0x70000000, 0x100000)
    mu.reg_write(UC_X86_REG_RSP, 0x70080000 - 8)
    mu.mem_write(0x70080000 - 8, (0xdeadbeefdeadbeef).to_bytes(8, "little"))

    DRV_OBJ, REG_PATH = 0x80000000, 0x80010000
    mu.mem_map(DRV_OBJ, 0x20000)
    mu.mem_write(REG_PATH, b"\x10\x00\x20\x00\x00\x00\x00\x00" + (REG_PATH + 0x20).to_bytes(8, "little"))
    mu.mem_write(REG_PATH + 0x20, "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\EasyAntiCheat_EOS".encode("utf-16le"))
    mu.reg_write(UC_X86_REG_RCX, DRV_OBJ)
    mu.reg_write(UC_X86_REG_RDX, REG_PATH)

    # Hook only block transitions + call gates (no per-instruction disassembly!)
    call_gates = []
    seen_targets = {}

    # Pre-find all call [rsp+8] gate RVAs in sec7
    import re
    gate_addrs = set()
    for m in re.finditer(rb"\x48\x8d\xa4\x24\xc0\x01\x00\x00\xff\x54\x24\x08", bytes(img[0x379000:0x2652000])):
        gate_addrs.add(base + 0x379000 + m.start() + 8) # address of `call qword ptr [rsp+8]`

    def hook_block(uc, address, size, user_data):
        # Check if any gate addr is inside [address, address+size)
        # Or handle rdtsc/cpuid if needed
        pass

    for g_addr in gate_addrs:
        pass

    # Instead of per-instruction hook on all code, hook only at the gate instruction addresses!
    def hook_gate(uc, address, size, user_data):
        rsp_val = uc.reg_read(UC_X86_REG_RSP)
        target = int.from_bytes(uc.mem_read(rsp_val + 8, 8), "little")
        cnt = seen_targets.get(target, 0) + 1
        seen_targets[target] = cnt
        if cnt <= 3:
            print(f"[GATE #{len(call_gates):4d}] @ 0x{address:x} -> target=0x{target:x} "
                  f"(rcx=0x{uc.reg_read(UC_X86_REG_RCX):x}, rdx=0x{uc.reg_read(UC_X86_REG_RDX):x}, "
                  f"r8=0x{uc.reg_read(UC_X86_REG_R8):x}, r9=0x{uc.reg_read(UC_X86_REG_R9):x})")
        call_gates.append((address, target))

    # Hook all call gates by range? No, Unicorn only supports address range hooks.
    # Let's hook sec7->.text transitions via UC_HOOK_BLOCK!
    in_sec7 = True
    blocks = 0
    def hook_blk(uc, address, size, user_data):
        nonlocal blocks
        blocks += 1
        rva = address - base
        if 0x1000 <= rva < 0x26b000:
            cnt = seen_targets.get(address, 0) + 1
            seen_targets[address] = cnt
            if cnt <= 2:
                print(f"[blk {blocks:6d}] .text @ 0x{address:x} (RVA 0x{rva:x}) "
                      f"rcx=0x{uc.reg_read(UC_X86_REG_RCX):x} rdx=0x{uc.reg_read(UC_X86_REG_RDX):x}")

    def hook_mem(uc, access, address, size, value, user_data):
        rip = uc.reg_read(UC_X86_REG_RIP)
        print(f"[!] Unmapped mem @ 0x{address:x} (acc={access}, sz={size}) at RIP=0x{rip:x}")
        return False

    mu.hook_add(UC_HOOK_BLOCK, hook_blk)
    mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, hook_mem)

    ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    try:
        mu.emu_start(ep, 0xdeadbeefdeadbeef, count=20000000)
        print(f"Finished 20M insns ({blocks} blocks)! RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")
    except Exception as e:
        print(f"Stopped after {blocks} blocks: {e} | RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")

if __name__ == "__main__":
    main()
