"""
extract_tables.py - Extract cryptographic keys, module manifest, and flattened dispatchers
from EasyAntiCheat_EOS.sys.
"""
import pefile
import struct
import re

DRV_PATH = r"T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.sys"

def main():
    pe = pefile.PE(DRV_PATH, fast_load=False)
    data = pe.get_memory_mapped_image()
    base = pe.OPTIONAL_HEADER.ImageBase

    # 1. RSA SubjectPublicKeyInfo OID: 06 09 2A 86 48 86 F7 0D 01 01 01
    rsa_oid = bytes.fromhex("06092A864886F70D010101")
    rsa_hits = [m.start() for m in re.finditer(re.escape(rsa_oid), data)]
    print(f"[+] RSA SPKI OID hits: {len(rsa_hits)}")
    for off in rsa_hits:
        # Walk back up to 16 bytes for SEQUENCE header 0x30 0x82
        hdr = max(0, off - 12)
        seq_idx = data[hdr:off].find(b"\x30\x82")
        spki_rva = hdr + seq_idx if seq_idx != -1 else off
        spki_len = struct.unpack_from(">H", data, spki_rva + 2)[0] + 4 if seq_idx != -1 else 0
        print(f"    VA 0x{base + spki_rva:x} (RVA 0x{spki_rva:x}), ASN.1 len={spki_len} bytes")

    # 2. ECDSA secp256r1 OID: 06 08 2A 86 48 CE 3D 03 01 07
    ec_oid = bytes.fromhex("06082A8648CE3D030107")
    ec_hits = [m.start() for m in re.finditer(re.escape(ec_oid), data)]
    print(f"[+] ECDSA secp256r1 OID hits: {len(ec_hits)}")
    for off in ec_hits:
        print(f"    VA 0x{base + off:x} (RVA 0x{off:x})")

    # 3. Module manifest tags at 0x1402fe990
    manifest_rva = 0x2fe990
    raw_tags = data[manifest_rva:manifest_rva + 180]
    tags = [raw_tags[i:i+4].decode("ascii", "replace") for i in range(0, 180, 4)]
    print(f"\n[+] Module manifest @ VA 0x{base + manifest_rva:x} ({len(tags)} tags):")
    print("   ", " ".join(tags))

    # 4. Flattened functions in .text (>= 0x600 bytes)
    pdata_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".pdata"][0]
    pdata = pdata_sec.get_data()
    flat = []
    for i in range(0, len(pdata) - 11, 12):
        begin, end, _ = struct.unpack_from("<III", pdata, i)
        if 0x1000 <= begin < 0x26b000 and (end - begin) >= 0x600:
            flat.append((begin, end - begin))
    flat.sort(key=lambda x: -x[1])
    print(f"\n[+] Flattened .text functions (>= 0x600 bytes): {len(flat)}")
    for rva, sz in flat[:15]:
        print(f"    VA 0x{base + rva:x} (RVA 0x{rva:06x}) size=0x{sz:x}")

    # 5. Image B boundaries & function count
    imgb = []
    for i in range(0, len(pdata) - 11, 12):
        begin, end, _ = struct.unpack_from("<III", pdata, i)
        if 0x379000 <= begin < 0x2652000:
            imgb.append((begin, end))
    print(f"\n[+] Image B .pdata functions: {len(imgb)}, span 0x{base + imgb[0][0]:x} .. 0x{base + imgb[-1][1]:x}")

if __name__ == "__main__":
    main()
