"""
fetch_and_unpack_cdn.py - Replicates FortniteClient-Win64-Shipping_EAC_EOS.exe's
static CDN fetch and reverse byte-chaining decryption for the win64 EAC module.

Recovered from FortniteClient-Win64-Shipping_EAC_EOS.exe:
  - URL template @ 0x140414c17:
      https://modules-cdn.eac-prod.on.epicgames.com/modules/{{productid}}/{{deploymentid}}/{{system}}
  - User-Agent @ 0x140415f45: EasyAntiCheat-Client/1.0
  - Accept @ 0x1404152d1: application/octet-stream
  - Accept-Encoding @ 0x140414cb2: identity
"""
import os
import json
import hashlib
import datetime
import urllib.request
import pefile

ROOT = r"T:\EAC Reversal"
SETTINGS_PATH = os.path.join(ROOT, "samples", "03_Game_EasyAntiCheat_Folder", "Settings.json")
OUT_DIR = os.path.join(ROOT, "samples", "Unpacked_EAC")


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


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    product_id = cfg["productid"]
    deployment_id = cfg["deploymentid"]
    url = f"https://modules-cdn.eac-prod.on.epicgames.com/modules/{product_id}/{deployment_id}/win64"

    print(f"[*] Fetching {url}")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "EasyAntiCheat-Client/1.0",
            "Accept": "application/octet-stream",
            "Accept-Encoding": "identity",
            "Cache-Control": "max-age=0",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read()
        print(f"[+] HTTP {resp.status}: {len(raw):,} bytes | Last-Modified: {resp.headers.get('Last-Modified')}")
        print(f"[+] ETag: {resp.headers.get('ETag')} | SHA-256: {hashlib.sha256(raw).hexdigest()}")

    dec = decrypt_payload(bytearray(raw))
    if dec[:2] != b"MZ":
        raise RuntimeError(f"Decrypted payload does not start with MZ: {dec[:16].hex()}")

    pe = pefile.PE(data=bytes(dec), fast_load=True)
    ts = datetime.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, datetime.UTC)
    out_dll = os.path.join(OUT_DIR, "easyanticheat_x64_latest.unpacked.dll")
    with open(out_dll, "wb") as f:
        f.write(dec)
    print(f"[+] Decrypted valid x64 PE -> {out_dll} (PE Timestamp: {ts})")
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1", "replace")
        print(f"    {name:10s} VA=0x{s.VirtualAddress:08x} VSize=0x{s.Misc_VirtualSize:08x}")


if __name__ == "__main__":
    main()
