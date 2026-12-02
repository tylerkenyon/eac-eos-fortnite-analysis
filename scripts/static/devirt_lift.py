import os
import re
import struct
import pefile
import capstone

SYS_PATH = r"T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw = f.read()

IB = pe.OPTIONAL_HEADER.ImageBase  # 0x140000000
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def va_to_off(va: int) -> int:
    return pe.get_offset_from_rva(va - IB)

def disasm_va(va: int, count: int = 40):
    off = va_to_off(va)
    chunk = raw[off:off + count * 15]
    lines = []
    for i, insn in enumerate(md.disasm(chunk, va)):
        lines.append(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        if i + 1 >= count:
            break
    return "\n".join(lines)

print("=== 1. API Resolver 0x1401bf566 ===")
print(disasm_va(0x1401bf566, 45))

print("\n=== 2. First 3 Callers of 0x1401bf566 (context -40..+16 bytes) ===")
text_sec = pe.sections[0]
text_va = IB + text_sec.VirtualAddress
text_data = text_sec.get_data()
target_rva = 0x1bf566
found = 0
for i in range(len(text_data) - 5):
    if text_data[i] == 0xE8:
        rel = struct.unpack_from("<i", text_data, i + 1)[0]
        if text_sec.VirtualAddress + i + 5 + rel == target_rva:
            call_va = text_va + i
            print(f"\nCaller @ 0x{call_va:x}:")
            print(disasm_va(call_va - 32, 16))
            found += 1
            if found >= 3:
                break

print("\n=== 3. save_ctx @ 0x140379005 & Entry @ 0x14026aeb8 ===")
print("Entry 0x14026aeb8:")
print(disasm_va(0x14026aeb8, 25))
print("\n0x1401fd1a9:")
print(disasm_va(0x1401fd1a9, 25))
print("\n0x140449896 (Image B):")
print(disasm_va(0x140449896, 25))
print("\nsave_ctx 0x140379005:")
print(disasm_va(0x140379005, 45))

print("\n=== 4. ASN.1 DER Keys / BCRYPT Blobs / Cryptographic Constants in .rdata ===")
rdata = [s for s in pe.sections if s.Name.startswith(b".rdata")][0]
rdata_va = IB + rdata.VirtualAddress
rdata_bytes = rdata.get_data()

# Search for DER SEQUENCE (0x30 0x82 xx xx) or (0x30 0x81 xx)
der_hits = []
for m in re.finditer(rb"\x30\x82[\x01-\x08].\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", rdata_bytes):
    va = rdata_va + m.start()
    seq_len = struct.unpack_from(">H", rdata_bytes, m.start() + 2)[0]
    der_hits.append((va, seq_len, rdata_bytes[m.start():m.start()+seq_len+4]))
print(f"RSA SPKI (30 82 .. 30 0d 06 09 2a 86 48 86 f7 0d 01 01 01) hits: {len(der_hits)}")
for va, slen, blob in der_hits:
    print(f"  RSA SPKI @ 0x{va:x}, len={slen+4}, sha256={__import__('hashlib').sha256(blob).hexdigest()[:16]}...")

# Also check raw RSA1 / ECS1 / BCRYPT_RSAPUBLIC_MAGIC (0x31415352)
for magic, label in [(b"RSA1", "BCRYPT RSA1"), (b"RSA2", "BCRYPT RSA2"), (b"ECS1", "BCRYPT ECS1"), (b"ECS3", "BCRYPT ECS3")]:
    offs = [m.start() for m in re.finditer(re.escape(magic), rdata_bytes)]
    if offs:
        print(f"  {label}: {len(offs)} hits at {[hex(rdata_va+o) for o in offs[:10]]}")

print("\n=== 5. Hardware / DMA / PCIe / Kernel Constants in .text & Section 7 ===")
patterns = {
    "OUT DX, EAX (0xEF) / IN EAX, DX (0xED) [CF8/CFC PCI]": rb"\xba\xf8\x0c\x00\x00|\xba\xfc\x0c\x00\x00",
    "CPUID (0F A2)": rb"\x0f\xa2",
    "RDTSC (0F 31)": rb"\x0f\x31",
    "RDTSCP (0F 01 F9)": rb"\x0f\x01\xf9",
    "RDMSR (0F 32)": rb"\x0f\x32",
    "WRMSR (0F 30)": rb"\x0f\x30",
    "MOV reg, CR3 (0F 20 D8..DF)": rb"\x0f\x20[\xd8-\xdf]",
    "MOV reg, CR0 (0F 20 C0..C7)": rb"\x0f\x20[\xc0-\xc7]",
    "MOV reg, CR4 (0F 20 E0..E7)": rb"\x0f\x20[\xe0-\xe7]",
    "MOV reg, DRx (0F 21)": rb"\x0f\x21[\xc0-\xff]",
    "SIDT (0F 01 /1)": rb"\x0f\x01[\x08-\x0f\x48-\x4f\x88-\x8f]",
    "SGDT (0F 01 /0)": rb"\x0f\x01[\x00-\x07\x40-\x47\x80-\x87]",
    "VMCALL (0F 01 C1)": rb"\x0f\x01\xc1",
    "INVD (0F 08) / WBINVD (0F 09)": rb"\x0f[\x08\x09]",
    "SwapGS (0F 01 F8)": rb"\x0f\x01\xf8",
}
sec7 = pe.sections[7].get_data()
for name, pat in patterns.items():
    c_text = len(re.findall(pat, text_data))
    c_sec7 = len(re.findall(pat, sec7))
    print(f"  {name:45s}: .text={c_text:4d}, sec7={c_sec7:5d}")
