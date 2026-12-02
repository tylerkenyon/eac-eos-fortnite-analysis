import os, struct, pefile, capstone

DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
off = pe.get_offset_from_rva(0x1ae8f)
print("=== EAC DLL Resolver 0x18001ae8f..0x18001afe0 ===")
for insn in md.disasm(raw[off:off+260], 0x18001ae8f):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
