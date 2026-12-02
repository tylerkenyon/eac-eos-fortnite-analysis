import os, struct, pefile, capstone

DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()
IB = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# 1. Check syscall (0F 05) in .text and unnamed section
sec0 = pe.sections[0].get_data()
sec6 = pe.sections[6].get_data()
print(f"syscalls (0F 05): .text={sec0.count(b'\\x0f\\x05')}, sec6={sec6.count(b'\\x0f\\x05')}")

# 2. Find all calls to 0x18001ae5a (module resolver) and 0x18001aae3 (proc resolver)
for name, target_rva in [("mod_resolve (0x18001ae5a)", 0x1ae5a), ("proc_resolve (0x18001aae3)", 0x1aae3)]:
    hits = []
    for sname, sdata, sva in [(".text", sec0, 0x1000), ("sec6", sec6, 0x1e99000)]:
        for i in range(len(sdata) - 5):
            if sdata[i] == 0xE8:
                rel = struct.unpack_from("<i", sdata, i + 1)[0]
                if sva + i + 5 + rel == target_rva:
                    hits.append((sname, IB + sva + i))
    print(f"\n{name}: {len(hits)} direct calls -> {[(s, hex(a)) for s, a in hits[:15]]}")

# 3. Disassemble 0x18001aae3 first 45 instructions
off = pe.get_offset_from_rva(0x1aae3)
print("\n=== 0x18001aae3 ===")
for i, insn in enumerate(md.disasm(raw[off:off+200], 0x18001aae3)):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    if i >= 40:
        break

# 4. Disassemble 0x181f1a040..0x181f1a090 (where DllMain was at 60M steps)
off2 = pe.get_offset_from_rva(0x1f1a040)
print("\n=== 0x181f1a040 ===")
for i, insn in enumerate(md.disasm(raw[off2:off2+96], 0x181f1a040)):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    if i >= 20:
        break
