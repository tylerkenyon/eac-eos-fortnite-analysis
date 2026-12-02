"""
resolve_apis.py - Recover SplitMix64-variant API hashes from EasyAntiCheat_EOS.sys
by hashing exports of local Windows kernel binaries (ntoskrnl.exe, fltmgr.sys, ci.dll, etc.).
"""
import pefile
import struct
import os
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

DRV_PATH = r"T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.sys"

def splitmix64_eac(x: int) -> int:
    c = 0xbf58476d1ce4e5b9
    r8 = (x * c) & 0xFFFFFFFFFFFFFFFF
    shift = (r8 >> 0x3c) & 0xF
    rsi = ((r8 >> 0x20) >> shift) ^ r8
    rsi = (rsi * c) & 0xFFFFFFFFFFFFFFFF
    return (rsi ^ x) & 0xFFFFFFFFFFFFFFFF

def fnv1a_64(s: bytes) -> int:
    h = 0xcbf29ce484222325
    for b in s:
        h ^= b
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h

def main():
    pe = pefile.PE(DRV_PATH, fast_load=False)
    data = pe.get_memory_mapped_image()
    base = pe.OPTIONAL_HEADER.ImageBase

    # Collect all call sites of 0x1401bf566 and inspect the args passed in rcx, rdx, r8
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    callers = []
    for rva in range(0x1000, 0x26b000 - 5):
        if data[rva] == 0xE8:
            rel = struct.unpack_from("<i", data, rva + 1)[0]
            if rva + 5 + rel == 0x1bf566:
                callers.append(rva)

    print(f"[+] Found {len(callers)} calls to resolver 0x1401bf566")
    # Build export hash table from system32 kernel modules
    sys32 = r"C:\Windows\System32"
    mods = ["ntoskrnl.exe", "hal.dll", "ci.dll", r"drivers\fltmgr.sys", r"drivers\ndis.sys", r"drivers\fwpkclnt.sys"]
    fnv_map = {}
    sm_map = {}
    for m in mods:
        mp = os.path.join(sys32, m)
        if not os.path.exists(mp):
            continue
        mpe = pefile.PE(mp, fast_load=False)
        if hasattr(mpe, "DIRECTORY_ENTRY_EXPORT"):
            for sym in mpe.DIRECTORY_ENTRY_EXPORT.symbols:
                if sym.name:
                    name = sym.name
                    h_fnv = fnv1a_64(name)
                    fnv_map[h_fnv] = f"{os.path.basename(m)}!{name.decode('latin1')}"
                    sm_map[splitmix64_eac(h_fnv)] = f"{os.path.basename(m)}!{name.decode('latin1')}"
                    # Also try lowercase
                    h_fnv_l = fnv1a_64(name.lower())
                    fnv_map[h_fnv_l] = f"{os.path.basename(m)}!{name.decode('latin1')}"

    print(f"[+] Indexed {len(fnv_map)} kernel exports across {len(mods)} system modules")

    # Inspect first 10 callers of 0x1401bf566 for rcx/rdx/r8 constants
    for c in callers[:10]:
        insns = list(md.disasm(data[c - 48 : c], base + c - 48))
        regs = {}
        for insn in insns:
            if insn.mnemonic in ("mov", "movabs") and "," in insn.op_str:
                dst, src = [x.strip() for x in insn.op_str.split(",", 1)]
                if dst in ("rcx", "rdx", "r8", "ecx", "edx", "r8d") and src.startswith("0x"):
                    regs[dst] = int(src, 16)
        rcx = regs.get("rcx", 0)
        rdx = regs.get("rdx", 0)
        r8 = regs.get("r8", 0)
        print(f"  0x{base + c:x}: rcx=0x{rcx:x}, rdx=0x{rdx:x}, r8=0x{r8:x} | fnv_rdx={fnv_map.get(rdx, '-')}")

if __name__ == "__main__":
    main()
