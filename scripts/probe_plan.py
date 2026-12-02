import os, struct, pefile, capstone

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def dis(pe, raw, rva, n=25):
    ib = pe.OPTIONAL_HEADER.ImageBase
    off = pe.get_offset_from_rva(rva)
    return "\n".join(f"  0x{i.address:x}: {i.mnemonic} {i.op_str}" for i, _ in zip(md.disasm(raw[off:off+n*15], ib+rva), range(n)))

eac_path = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe_eac = pefile.PE(eac_path, fast_load=False)
with open(eac_path, "rb") as f:
    raw_eac = f.read()

print("=== EAC DLL EntryPoint (0x2f359) ===")
print(dis(pe_eac, raw_eac, 0x2f359, 30))

pdata = [s for s in pe_eac.sections if s.Name.startswith(b".pdata")][0].get_data()
funcs = [struct.unpack_from("<III", pdata, o)[:2] for o in range(0, len(pdata)-11, 12)]
print(f"\nEAC DLL .pdata functions: {len(funcs)}")
for b, e in sorted(funcs, key=lambda x: x[1]-x[0], reverse=True)[:10]:
    print(f"  0x{0x180000000+b:x} .. 0x{0x180000000+e:x} (size=0x{e-b:x})")

# Check BE.dll .packer1 stub after 0x18031135c
be_path = r"T:\BattlEye Reversal\samples\03_R6S_BattlEye\BE.dll"
pe_be = pefile.PE(be_path, fast_load=False)
with open(be_path, "rb") as f:
    raw_be = f.read()
print("\n=== BE.dll .packer1 Unpacker (0x31135c) ===")
print(dis(pe_be, raw_be, 0x31135c, 35))
