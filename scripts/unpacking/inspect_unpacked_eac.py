import os
import re
import shutil
import pefile
import datetime

OUT_DIR = r"T:\EAC Reversal\Analysis\Unpacked_EAC"
DEC_PATH = os.path.join(OUT_DIR, "easyanticheat_x64.decrypted.bin")
DLL_PATH = os.path.join(OUT_DIR, "easyanticheat_x64.unpacked.dll")

pe = pefile.PE(DEC_PATH, fast_load=False)
if not os.path.exists(DLL_PATH):
    shutil.copyfile(DEC_PATH, DLL_PATH)

ts = datetime.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, datetime.timezone.utc)
print(f"=== easyanticheat_x64.unpacked.dll ===")
print(f"Machine: 0x{pe.FILE_HEADER.Machine:04x}, TimeDateStamp: {pe.FILE_HEADER.TimeDateStamp} ({ts})")
print(f"EntryPoint: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:x}, ImageBase: 0x{pe.OPTIONAL_HEADER.ImageBase:x}")
print(f"SizeOfImage: 0x{pe.OPTIONAL_HEADER.SizeOfImage:x}, Subsystem: {pe.OPTIONAL_HEADER.Subsystem}")

print("\nSections:")
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin1", errors="replace")
    print(f"  {name:10s} VA=0x{s.VirtualAddress:08x} VSize=0x{s.Misc_VirtualSize:08x} RawSize=0x{s.SizeOfRawData:08x} Entropy={s.get_entropy():.2f} Chars=0x{s.Characteristics:08x}")

if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    print(f"\nImports ({len(pe.DIRECTORY_ENTRY_IMPORT)} DLLs):")
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("latin1", errors="replace")
        funcs = [imp.name.decode("latin1", errors="replace") if imp.name else f"ord_{imp.ordinal}" for imp in entry.imports]
        print(f"  {dll} ({len(funcs)}): {', '.join(funcs[:12])}{' ...' if len(funcs) > 12 else ''}")
else:
    print("\nImports: NONE (dynamically resolved)")

if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
    exps = [(e.ordinal, e.name.decode("latin1", errors="replace") if e.name else None, e.address) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols]
    print(f"\nExports ({len(exps)}):")
    for ord_num, name, addr in exps[:30]:
        print(f"  ord={ord_num} RVA=0x{addr:x} {name}")
else:
    print("\nExports: NONE")

with open(DEC_PATH, "rb") as f:
    raw = f.read()

ascii_strs = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", raw)]
utf16_strs = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", raw)]
print(f"\nPlaintext strings: {len(ascii_strs)} ASCII, {len(utf16_strs)} UTF-16LE")

interesting_kw = ("eac", "eos", "anticheat", "driver", "pipe", "ioctl", "dma", "pci", "usb", "tpm", "hwid", "self_check", "heartbeat", "fortnite", "epic", "cert", "x509", "ecdsa", "rsa", "telemetry", "pdb", "create_client", "easyanticheat")
hits = []
for s in ascii_strs + utf16_strs:
    sl = s.lower()
    if any(k in sl for k in interesting_kw):
        hits.append(s)

print(f"Interesting strings ({len(hits)}):")
seen = set()
for s in hits:
    if s not in seen:
        seen.add(s)
        print(f"  {s[:140]}")
        if len(seen) >= 80:
            break
