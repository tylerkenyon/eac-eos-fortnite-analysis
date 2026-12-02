import os, struct, pefile, unicorn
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

HEAP = [0x0000000020000000]
resolved_apis = []

def hook_exp(uc, addr, size, ud):
    name = export_addr_to_name.get(addr)
    if name:
        resolved_apis.append(name)
        print(f"  [API] {name}")
        ret = 0
        rsp = uc.reg_read(UC_X86_REG_RSP)
        rcx = uc.reg_read(UC_X86_REG_RCX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        r8 = uc.reg_read(UC_X86_REG_R8)
        r9 = uc.reg_read(UC_X86_REG_R9)
        if "AllocateVirtualMemory" in name:
            req = struct.unpack("<Q", uc.mem_read(r9, 8))[0]
            sz = max((req + 0xFFF) & ~0xFFF, 0x1000)
            b = HEAP[0]
            HEAP[0] += sz + 0x1000
            uc.mem_map(b, sz)
            uc.mem_write(rdx, struct.pack("<Q", b))
            uc.mem_write(r9, struct.pack("<Q", sz))
            ret = 0
        elif "QueryVirtualMemory" in name:
            # ZwQueryVirtualMemory(ProcessHandle, BaseAddress, MemoryInformationClass, MemoryInformation, Length, ReturnLength)
            info_cls = r8
            ret_len_ptr = struct.unpack("<Q", uc.mem_read(rsp + 0x30, 8))[0]
            buf_len = struct.unpack("<Q", uc.mem_read(rsp + 0x28, 8))[0]
            if info_cls == 2:  # MemoryMappedFilenameInformation -> UNICODE_STRING "\Device\HarddiskVolume3\Windows\System32\ntdll.dll"
                p = "\\Device\\HarddiskVolume3\\Windows\\System32\\ntdll.dll".encode("utf-16le")
                need = 16 + len(p) + 2
                if buf_len >= need and r9:
                    uc.mem_write(r9, struct.pack("<HHIQ", len(p), len(p)+2, 0, r9 + 16) + p + b"\x00\x00")
                if ret_len_ptr:
                    uc.mem_write(ret_len_ptr, struct.pack("<Q", need))
            elif info_cls == 0:  # MEMORY_BASIC_INFORMATION
                if buf_len >= 48 and r9:
                    uc.mem_write(r9, struct.pack("<QQIIQQI", rdx & ~0xFFF, 0x7FF800000000, 0x20, 0x200000, 0x1000, 0x20, 0x1000000))
                if ret_len_ptr:
                    uc.mem_write(ret_len_ptr, struct.pack("<Q", 48))
            ret = 0
        elif "OpenFile" in name or "CreateSection" in name:
            # Handle in *rcx
            if rcx:
                uc.mem_write(rcx, struct.pack("<Q", 0xCAFE0001))
            ret = 0
        elif "MapViewOfSection" in name:
            # ZwMapViewOfSection(SectionHandle, ProcessHandle, *BaseAddress, ZeroBits, CommitSize, SectionOffset, *ViewSize, ...)
            # r8 = *BaseAddress, [rsp+0x38] = *ViewSize
            vs_ptr = struct.unpack("<Q", uc.mem_read(rsp + 0x38, 8))[0]
            spe = pefile.PE(r"C:\Windows\System32\ntdll.dll", fast_load=False)
            simg = spe.get_memory_mapped_image(ImageBase=HEAP[0])
            msz = (len(simg) + 0xFFF) & ~0xFFF
            b = HEAP[0]
            HEAP[0] += msz + 0x1000
            uc.mem_map(b, msz)
            uc.mem_write(b, simg)
            if r8:
                uc.mem_write(r8, struct.pack("<Q", b))
            if vs_ptr:
                uc.mem_write(vs_ptr, struct.pack("<Q", msz))
            ret = 0
        elif "VirtualAlloc" in name:
            sz = max((rdx + 0xFFF) & ~0xFFF, 0x1000)
            b = HEAP[0]
            HEAP[0] += sz + 0x1000
            uc.mem_map(b, sz)
            ret = b
        elif "ProtectVirtualMemory" in name or "VirtualProtect" in name:
            ret = 0 if "Nt" in name or "Zw" in name else 1
        elif "GetProcessHeap" in name or "RtlCreateHeap" in name:
            ret = 0x11110000
        elif "HeapAlloc" in name or "RtlAllocateHeap" in name:
            sz = max((r8 + 0xFFF) & ~0xFFF, 0x1000)
            b = HEAP[0]
            HEAP[0] += sz + 0x1000
            uc.mem_map(b, sz)
            ret = b
        elif "RtlReAllocateHeap" in name:
            r9_sz = r9
            sz = max((r9_sz + 0xFFF) & ~0xFFF, 0x1000)
            b = HEAP[0]
            HEAP[0] += sz + 0x1000
            uc.mem_map(b, sz)
            if r8:
                try:
                    uc.mem_write(b, bytes(uc.mem_read(r8, min(sz, 0x1000))))
                except Exception:
                    pass
            ret = b
        elif "RtlFreeHeap" in name or "HeapFree" in name:
            ret = 1
        ret_ip = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RIP, ret_ip)
        uc.reg_write(UC_X86_REG_RAX, ret)

def hook_mem(uc, acc, addr, sz, val, ud):
    print(f"[MEM_ERR] acc={acc} addr=0x{addr:x} sz={sz} rip=0x{uc.reg_read(UC_X86_REG_RIP):x}")
    return False

mu.hook_add(unicorn.UC_HOOK_CODE, hook_exp, begin=0x7FF800000000, end=0x7FF830000000)
mu.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, hook_mem)

try:
    mu.emu_start(IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint, RET_ADDR, count=500000000)
except Exception as e:
    print(f"[!] Stopped: {e} @ RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")
print(f"[*] End RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}, RAX=0x{mu.reg_read(UC_X86_REG_RAX):x}, APIs={len(resolved_apis)}")
