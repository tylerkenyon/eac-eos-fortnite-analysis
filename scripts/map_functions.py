import os, struct, pefile, capstone

SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase

pdata = [s for s in pe.sections if s.Name.startswith(b".pdata")][0].get_data()
funcs = []
for o in range(0, len(pdata) - 11, 12):
    b, e, u = struct.unpack_from("<III", pdata, o)
    if b and e > b:
        funcs.append((IB + b, IB + e))
funcs.sort()

def find_func(va):
    for b, e in funcs:
        if b <= va < e:
            return b, e
    return None, None

# Map each of the 26 callers of 0x1401bf566 to its enclosing .pdata function!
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

print("=== 26 Callers of 0x1401bf566 Mapped to Enclosing Functions ===")
by_func = {}
for c in callers:
    fb, fe = find_func(c)
    by_func.setdefault((fb, fe), []).append(c)

for (fb, fe), cs in sorted(by_func.items(), key=lambda x: x[0][0] or 0):
    sz = (fe - fb) if fb else 0
    print(f"  Func 0x{fb or 0:x} (size=0x{sz:x}): {len(cs)} calls -> {[hex(x) for x in cs]}")

# Inspect the largest .text function 0x1400ac8b7 (size 0x500a) for hardware/kernel constants or calls
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
off = pe.get_offset_from_rva(0xac8b7)
calls_in_ac8b7 = set()
for insn in md.disasm(tdata[0xac8b7-0x1000:0xac8b7-0x1000+0x500a], 0x1400ac8b7):
    if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
        calls_in_ac8b7.add(int(insn.op_str, 16))
print(f"\n=== Callees of 0x1400ac8b7 ({len(calls_in_ac8b7)}) ===")
print([hex(x) for x in sorted(calls_in_ac8b7)[:25]])
