import os, struct, pefile, capstone

SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw = f.read()
IB = pe.OPTIONAL_HEADER.ImageBase

# Find all RIP-relative xrefs to 0x307fe0 and 0x304298 across .text and sec7
targets = {0x307fe0: "tbl_0x307fe0", 0x304298: "fn_0x304298", 0x3042a0: "fn_0x3042a0"}
for sec in [pe.sections[0], pe.sections[7]]:
    sname = sec.Name.rstrip(b"\x00").decode("latin1", errors="replace") or "sec7"
    sdata = sec.get_data()
    sva = sec.VirtualAddress
    for i in range(len(sdata) - 7):
        if sdata[i] in (0x48, 0x4C) and sdata[i+1] in (0x8B, 0x89, 0x8D) and (sdata[i+2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", sdata, i + 3)[0]
            tgt = sva + i + 7 + disp
            if tgt in targets:
                print(f"  [{sname:6s}] 0x{IB+sva+i:x} -> {targets[tgt]} (op=0x{sdata[i+1]:02x})")
