import os, struct, pefile, capstone

DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Disassemble 0x18001af90..0x18001b020 to see what 0x18001ae5a returns!
off = pe.get_offset_from_rva(0x1af80)
print("=== EAC DLL Resolver tail (0x18001af80+) ===")
for insn in md.disasm(raw[off:off+220], 0x18001af80):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    if insn.mnemonic == "ret":
        break

# Also disassemble 0x1800144b0..0x180014510 to see where div r8 gets r8
off2 = pe.get_offset_from_rva(0x14490)
print("\n=== EAC DLL 0x180014490..0x180014500 ===")
for insn in md.disasm(raw[off2:off2+120], 0x180014490):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
