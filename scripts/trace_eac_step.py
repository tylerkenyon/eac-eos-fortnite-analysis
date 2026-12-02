import os, struct, pefile, capstone, unicorn
from unicorn.x86_const import *

DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()

IB = pe.OPTIONAL_HEADER.ImageBase
IMG_SIZE = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF

mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
mu.mem_map(IB, IMG_SIZE)
mu.mem_write(IB, raw[:pe.OPTIONAL_HEADER.SizeOfHeaders])
for s in pe.sections:
    d = s.get_data()
    if d:
        mu.mem_write(IB + s.VirtualAddress, d)

STACK = 0x0000000000300000
mu.mem_map(STACK - 0x40000, 0x80000)
mu.reg_write(UC_X86_REG_RSP, STACK - 0x1000)
RET_ADDR = 0x00000000002FF000
mu.mem_write(RET_ADDR, b"\xc3")
mu.mem_write(STACK - 0x1000, struct.pack("<Q", RET_ADDR))

mu.reg_write(UC_X86_REG_RCX, IB)
mu.reg_write(UC_X86_REG_RDX, 1)
mu.reg_write(UC_X86_REG_R8, 0)

cnt = [0]
def hook_code(uc, addr, size, ud):
    cnt[0] += 1
    if cnt[0] <= 25 or addr == 0x1800144f2:
        print(f"  [{cnt[0]:5d}] RIP=0x{addr:x} RAX=0x{uc.reg_read(UC_X86_REG_RAX):x} R8=0x{uc.reg_read(UC_X86_REG_R8):x} R9=0x{uc.reg_read(UC_X86_REG_R9):x} R12=0x{uc.reg_read(UC_X86_REG_R12):x}")

mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
try:
    mu.emu_start(IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint, RET_ADDR, count=10000)
except Exception as e:
    print(f"Stopped at step {cnt[0]}: {e}, RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}, RAX=0x{mu.reg_read(UC_X86_REG_RAX):x}, RDX=0x{mu.reg_read(UC_X86_REG_RDX):x}, R8=0x{mu.reg_read(UC_X86_REG_R8):x}")
