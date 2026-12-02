import os, struct, pefile, capstone, unicorn
from unicorn.x86_const import *

DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()

IB = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
off = pe.get_offset_from_rva(0x144e0)
print("=== Code around 0x1800144f2 ===")
for insn in md.disasm(raw[off:off+64], 0x1800144e0):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
