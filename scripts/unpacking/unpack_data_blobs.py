"""
unpack_data_blobs.py - Extracts, decrypts, and decompresses the 3 embedded PE
payloads stored inside easyanticheat_x64_latest.unpacked.dll (.data section):
  1. Blob 1 (0x180103000, size @ 0x181640b30): byte-chained + compressed -> EasyAntiCheat_EOS.sys (46.17 MB)
  2. Blob 2 (0x181640b40, size @ 0x1816a9c90? / 0x6913f): byte-chained + compressed -> EasyAntiCheat_EOS_Setup.exe (1.04 MB)
  3. Blob 3 (0x1816a9ca0, size @ 0x1821d0470): compressed -> b.dll runtime agent (24.25 MB)

Uses Unicorn to invoke the DLL's native decompressor at 0x1800c9960.
"""
import os
import struct
import datetime
import pefile
import unicorn
from unicorn.x86_const import *

ROOT = r"T:\EAC Reversal"
OUT_DIR = os.path.join(ROOT, "samples", "Unpacked_EAC")
DLL_PATH = os.path.join(OUT_DIR, "easyanticheat_x64_latest.unpacked.dll")


def decrypt_payload(data: bytearray) -> bytearray:
    n = len(data)
    b = bytearray(data)
    b[n - 1] = (b[n - 1] + 3 - 3 * n) & 0xFF
    for i in range(n - 2, 0, -1):
        b[i] = (b[i] + (-3 * i - b[i + 1])) & 0xFF
    b[0] = (b[0] - b[1]) & 0xFF
    return b


def decompress_with_dll(pe: pefile.PE, raw: bytes, comp_data: bytes, out_sz: int) -> bytes:
    ib = pe.OPTIONAL_HEADER.ImageBase
    img_sz = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF

    mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    mu.mem_map(ib, img_sz)
    mu.mem_write(ib, raw[: pe.OPTIONAL_HEADER.SizeOfHeaders])
    for s in pe.sections:
        d = s.get_data()
        if d:
            mu.mem_write(ib + s.VirtualAddress, d)

    stack = 0x1000000
    mu.mem_map(stack - 0x40000, 0x80000)
    rsp = stack - 0x1000
    mu.reg_write(UC_X86_REG_RSP, rsp)

    iat_base = 0x7FF850000000
    mu.mem_map(iat_base, 0x10000)
    stubs = {}
    idx = 0
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("latin1")
        for imp in entry.imports:
            fn = imp.name.decode("latin1") if imp.name else f"ord_{imp.ordinal}"
            addr = iat_base + idx * 16
            mu.mem_write(addr, b"\xc3")
            mu.mem_write(imp.address, struct.pack("<Q", addr))
            stubs[addr] = (dll, fn)
            idx += 1

    heap = [0x40000000]

    def hook_iat(uc, addr, sz, ud):
        _, fn = stubs[addr]
        ret = 1
        if fn == "GetProcessHeap":
            ret = 0x11110000
        elif fn == "HeapAlloc":
            r8 = uc.reg_read(UC_X86_REG_R8)
            sz_a = max((r8 + 0xFFF) & ~0xFFF, 0x1000)
            b = heap[0]
            heap[0] += sz_a + 0x1000
            uc.mem_map(b, sz_a)
            ret = b
        elif fn == "HeapFree":
            ret = 1
        uc.reg_write(UC_X86_REG_RAX, ret)

    mu.hook_add(unicorn.UC_HOOK_CODE, hook_iat, begin=iat_base, end=iat_base + 0x10000)

    in_addr = 0x20000000
    mu.mem_map(in_addr, (len(comp_data) + 0xFFF) & ~0xFFF)
    mu.mem_write(in_addr, comp_data)
    out_addr = 0x30000000
    mu.mem_map(out_addr, (out_sz + 0xFFF) & ~0xFFF)

    ret_addr = 0x2FF000
    mu.mem_map(ret_addr, 0x1000)
    mu.mem_write(ret_addr, b"\xc3")

    mu.mem_write(rsp, struct.pack("<Q", ret_addr))
    mu.mem_write(rsp + 0x20, struct.pack("<I", 1))
    mu.mem_write(rsp + 0x68, struct.pack("<I", 3))
    mu.reg_write(UC_X86_REG_RCX, in_addr)
    mu.reg_write(UC_X86_REG_RDX, len(comp_data))
    mu.reg_write(UC_X86_REG_R8, out_addr)
    mu.reg_write(UC_X86_REG_R9, out_sz)

    mu.emu_start(ib + 0xC9960, ret_addr, count=500_000_000)
    rax = mu.reg_read(UC_X86_REG_RAX)
    if rax != out_sz:
        raise RuntimeError(f"Decompression size mismatch: got {rax}, expected {out_sz}")
    return bytes(mu.mem_read(out_addr, out_sz))


def main():
    with open(DLL_PATH, "rb") as f:
        raw = f.read()
    pe = pefile.PE(data=raw, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase

    b1_size = struct.unpack_from("<I", pe.get_data(0x181640B30 - ib, 4), 0)[0]
    b3_size = struct.unpack_from("<I", pe.get_data(0x1821D0470 - ib, 4), 0)[0]

    blobs = [
        ("blob1_driver.sys", 0x180103000, b1_size, True),
        ("blob2_setup.exe", 0x181640B40, 0x6913F, True),
        ("blob3_b.dll", 0x1816A9CA0, b3_size, False),
    ]

    for fname, va, size, byte_chained in blobs:
        chunk = pe.get_data(va - ib, size)
        if byte_chained:
            chunk = bytes(decrypt_payload(bytearray(chunk)))
        out_sz = struct.unpack_from("<I", chunk, 0)[0]
        pe_bytes = decompress_with_dll(pe, raw, chunk[4:], out_sz)
        sub_pe = pefile.PE(data=pe_bytes, fast_load=True)
        ts = datetime.datetime.fromtimestamp(sub_pe.FILE_HEADER.TimeDateStamp, datetime.UTC)
        out_path = os.path.join(OUT_DIR, f"easyanticheat_x64_latest_{fname}")
        with open(out_path, "wb") as f:
            f.write(pe_bytes)
        print(f"[+] {fname:18s} -> {len(pe_bytes):10,} B | TS={ts} | Subsys={sub_pe.OPTIONAL_HEADER.Subsystem} | {out_path}")


if __name__ == "__main__":
    main()
