import os, struct, pefile, capstone

# Inspect the 0x18001ae8f crash in EAC DLL & inspect .text functions
DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
off = pe.get_offset_from_rva(0x1ae70)
print("=== EAC DLL around 0x18001ae8f ===")
for insn in md.disasm(raw[off:off+80], 0x18001ae70):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
