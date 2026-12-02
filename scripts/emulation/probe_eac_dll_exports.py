import os, struct, pefile, capstone, unicorn
from unicorn.x86_const import *

DLL_PATH = r"T:\EAC Reversal\samples\Unpacked_EAC\easyanticheat_x64.unpacked.dll"
pe = pefile.PE(DLL_PATH, fast_load=False)
with open(DLL_PATH, "rb") as f:
    raw = f.read()

IB = pe.OPTIONAL_HEADER.ImageBase
IMG_SIZE = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF

mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
mu.mem_map(IB, IMG_SIZE)
mu.mem_write(IB, raw[:pe.OPTIONAL_HEADER.SizeOfHeaders])
for s in pe.sections:
    d = s.get_data()
    if d:
        mu.mem_write(IB + s.VirtualAddress, d)

STACK = 0x0000000000300000
mu.mem_map(STACK - 0x40000, 0x80000)
mu.reg_write(UC_X86_REG_RSP, STACK - 0x1000)

TEB = 0x0000000000500000
PEB = 0x0000000000510000
LDR = 0x0000000000520000
mu.mem_map(TEB, 0x40000)
mu.reg_write(UC_X86_REG_GS_BASE, TEB)
mu.mem_write(TEB + 0x30, struct.pack("<Q", TEB))
mu.mem_write(TEB + 0x40, struct.pack("<Q", 0x1000))
mu.mem_write(TEB + 0x48, struct.pack("<Q", 0x1004))
mu.mem_write(TEB + 0x60, struct.pack("<Q", PEB))
mu.mem_write(PEB + 0x10, struct.pack("<Q", IB))
mu.mem_write(PEB + 0x18, struct.pack("<Q", LDR))

sys_dlls = [
    ("ntdll.dll", r"C:\Windows\System32\ntdll.dll", 0x7FF800000000),
    ("KERNEL32.dll", r"C:\Windows\System32\kernel32.dll", 0x7FF810000000),
    ("KERNELBASE.dll", r"C:\Windows\System32\kernelbase.dll", 0x7FF820000000),
]
export_addr_to_name = {}
ldr_info = [(IB, IMG_SIZE, "C:\\easyanticheat_x64.dll", "easyanticheat_x64.dll")]
for name, path, base_addr in sys_dlls:
    spe = pefile.PE(path, fast_load=False)
    simg = spe.get_memory_mapped_image(ImageBase=base_addr)
    msz = (len(simg) + 0xFFF) & ~0xFFF
    mu.mem_map(base_addr, msz)
    mu.mem_write(base_addr, simg)
    ldr_info.append((base_addr, msz, path, name))
    if hasattr(spe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in spe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                export_addr_to_name[base_addr + exp.address] = f"{name}!{exp.name.decode('latin1')}"

STR_BASE = LDR + 0x800
def write_ustr(off, s):
    enc = s.encode("utf-16le")
    mu.mem_write(STR_BASE + off, enc + b"\x00\x00")
    return struct.pack("<HHIQ", len(enc), len(enc)+2, 0, STR_BASE + off)

n_ent = len(ldr_info)
ent_addrs = [LDR + 0x100 * (i + 1) for i in range(n_ent)]
mu.mem_write(LDR + 0x10, struct.pack("<QQ", ent_addrs[0], ent_addrs[-1]))
mu.mem_write(LDR + 0x20, struct.pack("<QQ", ent_addrs[0] + 0x10, ent_addrs[-1] + 0x10))
for i, (baddr, msz, full, bname) in enumerate(ldr_info):
    e = ent_addrs[i]
    nxt = ent_addrs[i + 1] if i + 1 < n_ent else LDR + 0x10
    prv = ent_addrs[i - 1] if i > 0 else LDR + 0x10
    mu.mem_write(e + 0x00, struct.pack("<QQ", nxt, prv))
    nxt_m = (ent_addrs[i + 1] + 0x10) if i + 1 < n_ent else LDR + 0x20
    prv_m = (ent_addrs[i - 1] + 0x10) if i > 0 else LDR + 0x20
    mu.mem_write(e + 0x10, struct.pack("<QQ", nxt_m, prv_m))
    mu.mem_write(e + 0x30, struct.pack("<Q", baddr))
    mu.mem_write(e + 0x40, struct.pack("<I", msz))
    mu.mem_write(e + 0x48, write_ustr(i * 0x200, full))
    mu.mem_write(e + 0x58, write_ustr(i * 0x200 + 0x100, bname))

RET_ADDR = 0x00000000002FF000
mu.mem_write(RET_ADDR, b"\xc3")
mu.mem_write(STACK - 0x1000, struct.pack("<Q", RET_ADDR))
mu.reg_write(UC_X86_REG_RCX, IB)
mu.reg_write(UC_X86_REG_RDX, 1)
mu.reg_write(UC_X86_REG_R8, 0)

# Hook 0x18001ae5a (module resolver) and .text blocks in DllMain
seen_text = []
def hook_blk(uc, addr, sz, ud):
    if 0x180001000 <= addr < 0x1800e8000:
        if addr not in seen_text:
            seen_text.append(addr)
            if len(seen_text) <= 40:
                print(f"  [.text] 0x{addr:x} rcx=0x{uc.reg_read(UC_X86_REG_RCX):x} rdx=0x{uc.reg_read(UC_X86_REG_RDX):x}")
    elif addr == RET_ADDR:
        print(f"[+] DllMain returned! RAX=0x{uc.reg_read(UC_X86_REG_RAX):x}")
        uc.emu_stop()

def hook_ret_resolve(uc, addr, sz, ud):
    print(f"  [RESOLVE_RET] RAX=0x{uc.reg_read(UC_X86_REG_RAX):x}")

mu.hook_add(unicorn.UC_HOOK_BLOCK, hook_blk)
mu.hook_add(unicorn.UC_HOOK_CODE, hook_ret_resolve, begin=0x18001afb2, end=0x18001afb4)
mu.emu_start(IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint, RET_ADDR, count=500000)
print(f"Stopped at RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}, unique .text blocks={len(seen_text)}")
