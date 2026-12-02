import os, struct, pefile

# 1. Inspect EAC DLL .data section (0x101000..0x1e92000) and check what DllMain decrypts
DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()

data_sec = [s for s in pe.sections if s.Name.startswith(b".data")][0]
dbytes = data_sec.get_data()
print(f"EAC DLL .data: VA=0x{data_sec.VirtualAddress:x}, size=0x{len(dbytes):x}")
print(f"  First 64 bytes: {dbytes[:64].hex()}")

# 2. Check all 1480+ .text functions in EasyAntiCheat_EOS.sys for hardware/kernel signatures
SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe_sys = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw_sys = f.read()

# Find all RIP-relative references to the 45-tag manifest (0x1402fe990) or nearby .rdata strings
# Wait: earlier find_xrefs found 0 LEA xrefs to 0x2fe990. Why? Maybe it's indexed via base + offset or via Image B!
# Let's check what is right before/after 0x2fe990 in .rdata!
off_man = pe_sys.get_offset_from_rva(0x2fe990)
print("\n=== EasyAntiCheat_EOS.sys .rdata around 0x1402fe990 ===")
print("  -64..+256 bytes ASCII:", "".join(chr(b) if 32<=b<127 else "." for b in raw_sys[off_man-64:off_man+256]))

# Check where strings \SystemRoot\System32\ntoskrnl.exe (0x14030913c) are referenced!
for s_rva, label in [(0x30913c, "ntoskrnl.exe"), (0x309184, "hvix64.exe"), (0x3091a4, "hvax64.exe")]:
    hits = []
    for sec in [pe_sys.sections[0], pe_sys.sections[7]]:
        sd = sec.get_data()
        sva = sec.VirtualAddress
        for i in range(len(sd) - 7):
            if sd[i] in (0x48, 0x4C) and sd[i+1] == 0x8D and (sd[i+2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", sd, i + 3)[0]
                if sva + i + 7 + disp == s_rva:
                    hits.append(0x140000000 + sva + i)
    print(f"  LEA xrefs to {label} (0x140{s_rva:x}): {[hex(x) for x in hits]}")
