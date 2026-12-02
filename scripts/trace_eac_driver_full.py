import os, struct, pefile, unicorn
from unicorn.x86_const import *

SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
base = pe.OPTIONAL_HEADER.ImageBase
img = bytearray(pe.get_memory_mapped_image())
img[0x313188:0x313190] = (0x123456789abcdef1).to_bytes(8, "little")
img_size = (len(img) + 0xfff) & ~0xfff

mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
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
reg_bytes = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\EasyAntiCheat_EOS".encode("utf-16le")
mu.mem_write(REG_PATH, struct.pack("<HHQ", len(reg_bytes), len(reg_bytes)+2, REG_PATH + 0x20))
mu.mem_write(REG_PATH + 0x20, reg_bytes + b"\x00\x00")
mu.reg_write(UC_X86_REG_RCX, DRV_OBJ)
mu.reg_write(UC_X86_REG_RDX, REG_PATH)

text_calls = []
resolver_hits = []
seen = set()

def hook_blk(uc, addr, size, ud):
    rva = addr - base
    if 0x1000 <= rva < 0x26b000:
        if addr == 0x1401bf566:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            ret = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx = uc.reg_read(UC_X86_REG_RDX)
            r8 = uc.reg_read(UC_X86_REG_R8)
            resolver_hits.append((ret - 5, rcx, rdx, r8))
            print(f"[RESOLVER] caller=0x{ret-5:x} rcx=0x{rcx:x} rdx=0x{rdx:x} r8=0x{r8:x}")
        elif addr not in seen:
            seen.add(addr)
            if len(seen) <= 60:
                text_calls.append(addr)

def hook_mem(uc, acc, addr, sz, val, ud):
    print(f"[MEM_ERR] acc={acc} addr=0x{addr:x} rip=0x{uc.reg_read(UC_X86_REG_RIP):x}")
    return False

mu.hook_add(unicorn.UC_HOOK_BLOCK, hook_blk)
mu.hook_add(unicorn.UC_HOOK_MEM_READ_UNMAPPED | unicorn.UC_HOOK_MEM_WRITE_UNMAPPED | unicorn.UC_HOOK_MEM_FETCH_UNMAPPED, hook_mem)

ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
try:
    mu.emu_start(ep, 0xdeadbeefdeadbeef, count=25000000)
except Exception as e:
    print(f"[*] Stopped: {e}, RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")

print(f"[*] Unique .text blocks hit: {len(seen)}, Resolver hits: {len(resolver_hits)}")
print(f"[*] Final RAX=0x{mu.reg_read(UC_X86_REG_RAX):x}")
for va in (0x140307fe0, 0x140304298, 0x1403042a0, 0x14031c681, 0x14031c689):
    val = struct.unpack("<Q", mu.mem_read(va, 8))[0]
    print(f"  [0x{va:x}] = 0x{val:016x}")
