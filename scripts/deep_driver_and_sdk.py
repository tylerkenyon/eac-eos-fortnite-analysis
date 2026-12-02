import os
import re
import struct
import pefile
import capstone

BASE = r"T:\EAC Reversal"
SYS_PATH = os.path.join(BASE, "01_Service_and_Driver", "EasyAntiCheat_EOS.sys")
EOS_SDK = os.path.join(BASE, "02_Game_Launchers_and_SDK", "EOSSDK-Win64-Shipping.dll")
UNPACKED_DLL = os.path.join(BASE, "Analysis", "Unpacked_EAC", "easyanticheat_x64.unpacked.dll")

pe_sys = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw_sys = f.read()
IB = pe_sys.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def disasm_pe(pe, raw, va, count=30):
    ib = pe.OPTIONAL_HEADER.ImageBase
    off = pe.get_offset_from_rva(va - ib)
    lines = []
    for i, insn in enumerate(md.disasm(raw[off:off + count * 15], va)):
        lines.append(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        if i + 1 >= count:
            break
    return "\n".join(lines)

print("=== 1. restore_ctx @ 0x14037912d ===")
print(disasm_pe(pe_sys, raw_sys, 0x14037912d, 45))

print("\n=== 2. BCRYPT ECS1 Keys in .rdata ===")
for va in [0x1402eaff0, 0x1402fec70]:
    off = pe_sys.get_offset_from_rva(va - IB)
    magic, cbKey = struct.unpack_from("<4sI", raw_sys, off)
    key_bytes = raw_sys[off:off + 8 + cbKey * 2]
    print(f"Key @ 0x{va:x}: magic={magic}, cbKey={cbKey} ({cbKey*8}-bit), hex={key_bytes.hex()}")

print("\n=== 3. Xrefs to Module Manifest 0x1402fe990 (LEA reg, [rip+disp]) ===")
target_rva = 0x2fe990
for sec in pe_sys.sections:
    sname = sec.Name.rstrip(b"\x00").decode("latin1", errors="replace")
    sdata = sec.get_data()
    sva = sec.VirtualAddress
    for i in range(len(sdata) - 7):
        if sdata[i] in (0x48, 0x4C) and sdata[i+1] == 0x8D and (sdata[i+2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", sdata, i + 3)[0]
            if sva + i + 7 + disp == target_rva:
                print(f"  LEA xref in {sname} @ 0x{IB + sva + i:x}")

print("\n=== 4. Interesting .rdata/.text strings in EasyAntiCheat_EOS.sys ===")
rdata = [s for s in pe_sys.sections if s.Name.startswith(b".rdata")][0]
rdata_bytes = rdata.get_data()
rdata_va = IB + rdata.VirtualAddress
for m in re.finditer(rb"[\x20-\x7e]{5,}", rdata_bytes):
    s = m.group(0).decode("ascii")
    sl = s.lower()
    if any(k in sl for k in ("eac", "device", "dosdevices", "filter", "registry", "pdb", "core", "hal", "pci", "acpi", "smbios", "disk", "nvme", "usb", "tpm", "vmx", "svm", "hv", "ntoskrnl", "fltmgr", "win32k", "ci.dll", "ndis", "tcpip")):
        print(f"  0x{rdata_va + m.start():x}: {s[:120]}")

print("\n=== 5. EOSSDK-Win64-Shipping.dll AntiCheat Exports ===")
pe_sdk = pefile.PE(EOS_SDK, fast_load=False)
with open(EOS_SDK, "rb") as f:
    raw_sdk = f.read()
ac_exps = []
for exp in pe_sdk.DIRECTORY_ENTRY_EXPORT.symbols:
    name = exp.name.decode("latin1") if exp.name else ""
    if "AntiCheat" in name:
        ac_exps.append((exp.ordinal, name, exp.address))
print(f"Total AntiCheat exports: {len(ac_exps)}")
for o, n, a in ac_exps[:15]:
    print(f"  ord={o:3d} RVA=0x{a:07x} {n}")
print("  ...")
for o, n, a in ac_exps[-5:]:
    print(f"  ord={o:3d} RVA=0x{a:07x} {n}")

print("\n=== 6. Disassembly of EOS_Platform_GetAntiCheatClientInterface (0x180e8fc40) ===")
print(disasm_pe(pe_sdk, raw_sdk, pe_sdk.OPTIONAL_HEADER.ImageBase + 0xe8fc40, 20))
