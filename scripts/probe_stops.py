import os, struct, pefile, capstone

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# 1. Check BEService.exe @ 0x1442b475b
BES = r"T:\BattlEye Reversal\samples\01_Driver_and_Services\BEService.exe"
pe_bes = pefile.PE(BES, fast_load=False)
with open(BES, "rb") as f:
    raw_bes = f.read()
off = pe_bes.get_offset_from_rva(0x42b4740)
print("=== BEService.exe @ 0x1442b4740 ===")
for insn in md.disasm(raw_bes[off:off+96], 0x1442b4740):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")

# 2. Check EasyAntiCheat_EOS.sys @ 0x1400c8943 (where DriverEntry stopped early)
SYS = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe_sys = pefile.PE(SYS, fast_load=False)
with open(SYS, "rb") as f:
    raw_sys = f.read()
off2 = pe_sys.get_offset_from_rva(0xc8943)
print("\n=== EasyAntiCheat_EOS.sys @ 0x1400c8943 ===")
for i, insn in enumerate(md.disasm(raw_sys[off2:off2+120], 0x1400c8943)):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    if i >= 25:
        break
