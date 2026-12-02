import os, struct, pefile, capstone

# Inspect EAC's 5 proc_resolve callers in sec6 + largest functions in .text
DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Also inspect EasyAntiCheat_EOS.sys: find the 19 functions calling 0x1401bf566 and see what arguments/structures they touch!
SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe_sys = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw_sys = f.read()

print("=== EasyAntiCheat_EOS.sys: Disassembly of 0x140032f9c (calls 0x1401bf566 4 times) ===")
off = pe_sys.get_offset_from_rva(0x32f9c)
for i, insn in enumerate(md.disasm(raw_sys[off:off+0x2ef], 0x140032f9c)):
    if insn.mnemonic == "call" or "movabs" in insn.mnemonic or "rip" in insn.op_str:
        print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")

print("\n=== EasyAntiCheat_EOS.sys: Disassembly of 0x14011d582 (calls 0x1401bf566 2 times) ===")
off2 = pe_sys.get_offset_from_rva(0x11d582)
for i, insn in enumerate(md.disasm(raw_sys[off2:off2+0x49c], 0x14011d582)):
    if insn.mnemonic == "call" or "movabs" in insn.mnemonic or "rip" in insn.op_str:
        print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
