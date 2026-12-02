import os, struct, pefile, capstone

# Inspect EasyAntiCheat_EOS.sys DriverEntry (0x1401fd1a9) and where it sets RAX=0x7fffffff
# Let's also check all 45 module tags at 0x1402fe990 and see what table structure surrounds them!
SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw = f.read()
IB = pe.OPTIONAL_HEADER.ImageBase

# Dump 512 bytes around 0x1402fe990 in hex+ASCII (16 bytes/line)
off = pe.get_offset_from_rva(0x2fe990)
print("=== .rdata around 0x1402fe990 (Module Manifest) ===")
for row in range(-4, 16):
    a = off + row * 16
    va = 0x1402fe990 + row * 16
    chunk = raw[a:a+16]
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    print(f"  0x{va:x}: {chunk.hex(' '):47s} | {asc}")

# Also search .rdata for ANY other ASCII strings >= 4 chars near 0x2fe990..0x30c000
rdata = [s for s in pe.sections if s.Name.startswith(b".rdata")][0]
rbytes = rdata.get_data()
rva_base = rdata.VirtualAddress
import re
print("\n=== All .rdata strings >= 6 chars in EasyAntiCheat_EOS.sys ===")
strs = [(IB + rva_base + m.start(), m.group(0).decode("ascii")) for m in re.finditer(rb"[\x20-\x7e]{6,}", rbytes)]
print(f"Total: {len(strs)}")
for va, s in strs[:60]:
    print(f"  0x{va:x}: {s[:100]}")
