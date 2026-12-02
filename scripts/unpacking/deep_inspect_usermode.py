import os
import re
import struct
import pefile
import capstone

BASE = r"T:\EAC Reversal"
UNPACKED_DLL = os.path.join(BASE, "Analysis", "Unpacked_EAC", "easyanticheat_x64.unpacked.dll")
SVC_EXE = os.path.join(BASE, "01_Service_and_Driver", "EasyAntiCheat_EOS.exe")
SVC_BAK = os.path.join(BASE, "01_Service_and_Driver", "EasyAntiCheat_EOS.exe.bak")
EOS_SDK = os.path.join(BASE, "02_Game_Launchers_and_SDK", "EOSSDK-Win64-Shipping.dll")
BASE_CER = os.path.join(BASE, "03_Game_EasyAntiCheat_Folder", "Certificates", "base.cer")

def disasm_bytes(code: bytes, addr: int, max_insns: int = 35, mode=capstone.CS_MODE_64):
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    out = []
    for i, insn in enumerate(md.disasm(code, addr)):
        out.append(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        if i + 1 >= max_insns:
            break
    return "\n".join(out)

print("=== 1. easyanticheat_x64.unpacked.dll Exports & Cage ===")
pe_eac = pefile.PE(UNPACKED_DLL, fast_load=False)
md64 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
base_addr = pe_eac.OPTIONAL_HEADER.ImageBase

for exp in pe_eac.DIRECTORY_ENTRY_EXPORT.symbols:
    name = exp.name.decode("latin1") if exp.name else f"ord_{exp.ordinal}"
    rva = exp.address
    raw = pe_eac.get_data(rva, 96)
    print(f"\nExport '{name}' @ RVA 0x{rva:x}:")
    print(disasm_bytes(raw, base_addr + rva, 18))

# Check unnamed section at 0x01e99000 for cage bridges / save_ctx
for s in pe_eac.sections:
    sname = s.Name.rstrip(b"\x00").decode("latin1", errors="replace")
    if s.VirtualAddress == 0x01e99000:
        sdata = s.get_data()
        # Check entry at +0x5 or +0x0
        print(f"\nUnnamed code section '{sname}' @ RVA 0x{s.VirtualAddress:x}, size=0x{len(sdata):x}")
        print(disasm_bytes(sdata[:128], base_addr + s.VirtualAddress, 25))
        # Count lea rsp, [rsp-0x1c0] (48 8d a4 24 40 fe ff ff) in .text
        text_sec = pe_eac.sections[0].get_data()
        bridges = text_sec.count(b"\x48\x8d\xa4\x24\x40\xfe\xff\xff")
        gates = sdata.count(b"\x48\x8d\xa4\x24\xc0\x01\x00\x00")
        print(f"  Cage bridges in .text: {bridges}, VM->native gates in section 7: {gates}")

print("\n=== 2. EasyAntiCheat_EOS.exe Strings & Diff vs .bak ===")
with open(SVC_EXE, "rb") as f:
    b1 = f.read()
with open(SVC_BAK, "rb") as f:
    b2 = f.read()

s1 = set(m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", b1))
s2 = set(m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", b2))
u1 = set(m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", b1))
u2 = set(m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", b2))
print(f"ASCII strings only in current EXE ({len(s1 - s2)}): {sorted(s1 - s2)[:20]}")
print(f"ASCII strings only in .bak ({len(s2 - s1)}): {sorted(s2 - s1)[:20]}")

svc_kw = ("pipe", "easyanticheat", "eos", "driver", "sys", "device", "ioctl", "tbs", "tpm", "service", "mutex", "event", "named", "registry", "system32", "certificate", "epic")
svc_hits = [s for s in sorted(s1 | u1) if any(k in s.lower() for k in svc_kw)]
print(f"Service key strings ({len(svc_hits)}):")
for s in svc_hits[:80]:
    print(f"  {s[:140]}")

print("\n=== 3. EOSSDK-Win64-Shipping.dll AntiCheat Strings ===")
with open(EOS_SDK, "rb") as f:
    eos_raw = f.read()
eos_strs = set(m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", eos_raw))
eos_u16 = set(m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", eos_raw))
eos_hits = [s for s in sorted(eos_strs | eos_u16) if any(k in s.lower() for k in ("anticheat", "easyanticheat", "easy anti-cheat", ".eac", "eac_", "eos_ac", "pipe", "sandboxid", "deploymentid"))]
print(f"EOSSDK AntiCheat strings ({len(eos_hits)}):")
for s in eos_hits[:80]:
    print(f"  {s[:140]}")
