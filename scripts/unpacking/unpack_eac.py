import os
import sys
import zlib
import struct
import hashlib
import pefile

BASE = r"T:\EAC Reversal"
OUT_DIR = os.path.join(BASE, "Analysis", "Unpacked_EAC")
os.makedirs(OUT_DIR, exist_ok=True)

def decrypt_payload(data: bytearray) -> bytearray:
    n = len(data)
    if n < 2:
        return data
    b = bytearray(data)
    b[n - 1] = (b[n - 1] + 3 - 3 * n) & 0xFF
    for i in range(n - 2, 0, -1):
        b[i] = (b[i] + (-3 * i - b[i + 1])) & 0xFF
    b[0] = (b[0] - b[1]) & 0xFF
    return b

def unpack_eac():
    eac_path = os.path.join(BASE, "04_Cached_Runtime_Module_prod-fn", "easyanticheat_x64.eac")
    with open(eac_path, "rb") as f:
        raw = f.read()
    print(f"[*] Loaded easyanticheat_x64.eac: {len(raw)} bytes, SHA256={hashlib.sha256(raw).hexdigest()}")
    dec = decrypt_payload(bytearray(raw))
    dec_path = os.path.join(OUT_DIR, "easyanticheat_x64.decrypted.bin")
    with open(dec_path, "wb") as f:
        f.write(dec)
    print(f"[*] Decrypted first 64 bytes: {dec[:64].hex()}")
    u16_12 = struct.unpack_from("<H", dec, 12)[0] if len(dec) > 14 else 0
    print(f"[*] u16 at offset 12: 0x{u16_12:04x}")
    if dec[:2] == b"MZ":
        print("[+] Decrypted payload is directly a PE (MZ)!")
    elif u16_12 == 0x5A4D:
        print("[+] Detected Kraken-compressed PE (0x5A4D at offset 12). Needs Kraken decompressor.")
    else:
        # Try raw deflate, zlib, or scanning for deflate/MZ
        for wbits, name in [(-15, "raw_deflate"), (15, "zlib"), (47, "gzip")]:
            try:
                out = zlib.decompress(bytes(dec), wbits)
                out_path = os.path.join(OUT_DIR, "easyanticheat_x64.unpacked.dll")
                with open(out_path, "wb") as f:
                    f.write(out)
                print(f"[+] Decompressed via {name}: {len(out)} bytes, magic={out[:4].hex()}")
                if out[:2] == b"MZ":
                    inspect_pe(out_path, "easyanticheat_x64.unpacked.dll")
                return
            except Exception as e:
                print(f"[-] {name} failed: {e}")

def inspect_pe(path: str, label: str):
    print(f"\n=== PE Inspection: {label} ({os.path.getsize(path)} bytes) ===")
    pe = pefile.PE(path, fast_load=False)
    print(f"Machine: 0x{pe.FILE_HEADER.Machine:04x}, TimeDateStamp: {pe.FILE_HEADER.TimeDateStamp}, EntryPoint: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:x}, ImageBase: 0x{pe.OPTIONAL_HEADER.ImageBase:x}")
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1", errors="replace")
        print(f"  Section {name:10s} VA=0x{s.VirtualAddress:08x} VSize=0x{s.Misc_VirtualSize:08x} RawSize=0x{s.SizeOfRawData:08x} Chars=0x{s.Characteristics:08x}")
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        print(f"  Imports ({len(pe.DIRECTORY_ENTRY_IMPORT)} DLLs):")
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin1", errors="replace")
            funcs = [imp.name.decode("latin1", errors="replace") if imp.name else f"ord_{imp.ordinal}" for imp in entry.imports]
            print(f"    {dll}: {len(funcs)} funcs ({', '.join(funcs[:8])}{'...' if len(funcs)>8 else ''})")
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        exps = [e.name.decode("latin1", errors="replace") if e.name else f"ord_{e.ordinal}" for e in pe.DIRECTORY_ENTRY_EXPORT.symbols]
        print(f"  Exports ({len(exps)}): {', '.join(exps[:15])}{'...' if len(exps)>15 else ''}")

def diff_services():
    p1 = os.path.join(BASE, "01_Service_and_Driver", "EasyAntiCheat_EOS.exe")
    p2 = os.path.join(BASE, "01_Service_and_Driver", "EasyAntiCheat_EOS.exe.bak")
    inspect_pe(p1, "EasyAntiCheat_EOS.exe")
    inspect_pe(p2, "EasyAntiCheat_EOS.exe.bak")
    with open(p1, "rb") as f1, open(p2, "rb") as f2:
        b1, b2 = f1.read(), f2.read()
    print(f"\n[*] Service EXE diff: len1={len(b1)}, len2={len(b2)}, delta={len(b1)-len(b2)} bytes")

def inspect_misc_files():
    files = [
        ("base.cer", os.path.join(BASE, "03_Game_EasyAntiCheat_Folder", "Certificates", "base.cer")),
        ("base.bin", os.path.join(BASE, "03_Game_EasyAntiCheat_Folder", "Certificates", "base.bin")),
        ("runtime.conf", os.path.join(BASE, "03_Game_EasyAntiCheat_Folder", "Certificates", "runtime.conf")),
        ("settings.bin", os.path.join(BASE, "04_Cached_Runtime_Module_prod-fn", "settings.bin")),
        ("metadata", os.path.join(BASE, "04_Cached_Runtime_Module_prod-fn", "easyanticheat_x64.eac.metadata")),
    ]
    for name, path in files:
        if not os.path.exists(path):
            print(f"[-] Missing: {path}")
            continue
        with open(path, "rb") as f:
            data = f.read()
        print(f"\n--- {name} ({len(data)} bytes) ---")
        print(f"Hex[:128]: {data[:128].hex()}")
        ascii_preview = "".join(chr(c) if 32 <= c < 127 else "." for c in data[:256])
        print(f"ASCII[:256]: {ascii_preview}")

if __name__ == "__main__":
    unpack_eac()
    diff_services()
    inspect_misc_files()
