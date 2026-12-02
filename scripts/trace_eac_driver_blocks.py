import os, struct, pefile, capstone

SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw = f.read()
IB = pe.OPTIONAL_HEADER.ImageBase

# Disassemble 0x1401bf5b2..0x1401bf65a and check what [0x140307fe0], [0x140304298], [0x1403042a0] do
# Wait: in 0x1401bf5b2: mov rdx, [0x140307fe0]; mov r8, [rdx + rcx] -> if rdx is 0xb3abe64faf113ed8, it's NOT a pointer yet!
# Where is DriverEntry's init? Let's trace the first 60 blocks of DriverEntry in fast_trace style.
import unicorn
from unicorn.x86_const import *

base = IB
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

# Log writes to 0x140300000..0x140371000 (.rdata/.data)
data_writes = []
def hook_w(uc, acc, addr, sz, val, ud):
    if 0x14030d000 <= addr < 0x140371000 and len(data_writes) < 40:
        data_writes.append((uc.reg_read(UC_X86_REG_RIP), addr, sz, val))

def hook_blk(uc, addr, sz, ud):
    rva = addr - base
    if 0x1000 <= rva < 0x26b000:
        print(f"  .text 0x{addr:x} (rcx=0x{uc.reg_read(UC_X86_REG_RCX):x}, rdx=0x{uc.reg_read(UC_X86_REG_RDX):x})")

mu.hook_add(unicorn.UC_HOOK_MEM_WRITE, hook_w, begin=0x14030d000, end=0x140371000)
mu.hook_add(unicorn.UC_HOOK_BLOCK, hook_blk)

try:
    mu.emu_start(base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, 0xdeadbeefdeadbeef, count=120000000)
except Exception as e:
    print(f"Stopped: {e} @ 0x{mu.reg_read(UC_X86_REG_RIP):x}")
print(f"Final RAX=0x{mu.reg_read(UC_X86_REG_RAX):x}, Data writes logged: {len(data_writes)}")
for va in (0x140307fe0, 0x140304298, 0x1403042a0):
    print(f"  [0x{va:x}] = 0x{struct.unpack('<Q', mu.mem_read(va, 8))[0]:016x}")
for rip, a, sz, v in data_writes[:20]:
    print(f"  0x{rip:x}: write [{sz}] 0x{a:x} = 0x{v:x}")
