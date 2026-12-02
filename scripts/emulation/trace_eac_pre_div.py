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

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ring = []
def hook_code(uc, addr, size, ud):
    code = bytes(uc.mem_read(addr, size))
    insns = list(md.disasm(code, addr))
    txt = f"{insns[0].mnemonic} {insns[0].op_str}" if insns else code.hex()
    ring.append((addr, txt, uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_RSI), uc.reg_read(UC_X86_REG_RCX)))
    if len(ring) > 35:
        ring.pop(0)

mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
try:
    mu.emu_start(IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint, RET_ADDR, count=100000)
except Exception as e:
    print(f"Stopped: {e} @ RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")
    print("Last 35 instructions:")
    for a, t, r8, rsi, rcx in ring:
        print(f"  0x{a:x}: {t:38s} | r8=0x{r8:x} rsi=0x{rsi:x} rcx=0x{rcx:x}")
