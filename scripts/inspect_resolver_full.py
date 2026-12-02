import os, struct, pefile, capstone

SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw = f.read()
IB = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Extract .data pointer cells referenced by all 26 callers of 0x1401bf566
text = pe.sections[0]
tdata = text.get_data()
tva = text.VirtualAddress
target_rva = 0x1bf566

callers = []
for i in range(len(tdata) - 5):
    if tdata[i] == 0xE8:
        rel = struct.unpack_from("<i", tdata, i + 1)[0]
        if tva + i + 5 + rel == target_rva:
            callers.append(IB + tva + i)

print(f"Found {len(callers)} callers of 0x1401bf566 in .text:")
for c in callers:
    off = pe.get_offset_from_rva(c - IB)
    # Find function start in .pdata
    print(f"  0x{c:x}")

# Also inspect 0x1401bf566 full body (all 120 instructions)
print("\n=== Full body of 0x1401bf566 ===")
off = pe.get_offset_from_rva(0x1bf566)
for i, insn in enumerate(md.disasm(raw[off:off+600], 0x1401bf566)):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    if insn.mnemonic == "ret":
        break
