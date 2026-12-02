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

def build_fake_sys_dll(base, name_str, exports):
    buf = bytearray(0x4000)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)
    struct.pack_into("<H", buf, 0x86, 1)
    struct.pack_into("<H", buf, 0x94, 0xF0)
    struct.pack_into("<H", buf, 0x98, 0x20B)
    struct.pack_into("<Q", buf, 0xB0, base)
    struct.pack_into("<I", buf, 0xD0, 0x4000)
    struct.pack_into("<I", buf, 0x104, 16)
    struct.pack_into("<II", buf, 0x108, 0x400, 0x1000)
    n = len(exports)
    exp_dir, addr_funcs, addr_names, addr_ords = 0x400, 0x430, 0x430 + n*4, 0x430 + n*8
    str_cur = addr_ords + n*2
    dll_name_rva = str_cur
    bn = name_str.encode("ascii") + b"\x00"
    buf[str_cur:str_cur+len(bn)] = bn
    str_cur += len(bn)
    stub_map = {}
    for idx, ename in enumerate(sorted(exports)):
        stub_rva = 0x2000 + idx * 16
        struct.pack_into("<I", buf, addr_funcs + idx*4, stub_rva)
        struct.pack_into("<I", buf, addr_names + idx*4, str_cur)
        struct.pack_into("<H", buf, addr_ords + idx*2, idx)
        eb = ename.encode("ascii") + b"\x00"
        buf[str_cur:str_cur+len(eb)] = eb
        str_cur += len(eb)
        buf[stub_rva] = 0xC3
        stub_map[base + stub_rva] = (name_str, ename)
    struct.pack_into("<IIHHIIIIIII", buf, exp_dir, 0, 0, 0, 0, dll_name_rva, 1, n, n, addr_funcs, addr_names, addr_ords)
    mu.mem_map(base, 0x10000)
    mu.mem_write(base, bytes(buf))
    return stub_map

NTDLL_BASE = 0x7FF800000000
K32_BASE = 0x7FF810000000
KBASE_BASE = 0x7FF820000000

stubs = {}
stubs.update(build_fake_sys_dll(NTDLL_BASE, "ntdll.dll", [
    "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtFreeVirtualMemory",
    "NtQuerySystemInformation", "NtQueryInformationProcess", "NtOpenProcess",
    "NtReadVirtualMemory", "NtQueryVirtualMemory", "NtCreateFile", "NtDeviceIoControlFile",
    "NtOpenSection", "NtMapViewOfSection", "NtCreateEvent", "NtWaitForSingleObject",
    "RtlInitUnicodeString", "RtlGetVersion", "RtlAddFunctionTable", "LdrLoadDll", "LdrGetProcedureAddress"
]))
stubs.update(build_fake_sys_dll(K32_BASE, "KERNEL32.dll", [
    "VirtualAlloc", "VirtualProtect", "VirtualFree", "GetProcessHeap", "HeapAlloc", "HeapFree",
    "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "GetModuleHandleA", "GetModuleHandleW",
    "CreateThread", "CreateEventW", "OpenEventW", "CreateFileW", "DeviceIoControl",
    "GetSystemTimeAsFileTime", "QueryPerformanceCounter", "GetCurrentProcessId", "GetCurrentThreadId"
]))
stubs.update(build_fake_sys_dll(KBASE_BASE, "KERNELBASE.dll", [
    "VirtualAlloc", "VirtualProtect", "GetProcAddress", "LoadLibraryExW", "GetModuleHandleW"
]))

# Populate InLoadOrderModuleList (LDR+0x10) AND InMemoryOrderModuleList (LDR+0x20)
E0, E1, E2, E3 = LDR + 0x100, LDR + 0x200, LDR + 0x300, LDR + 0x400
STR_BASE = LDR + 0x600
def write_ustr(off, s):
    enc = s.encode("utf-16le")
    mu.mem_write(STR_BASE + off, enc + b"\x00\x00")
    return struct.pack("<HHIQ", len(enc), len(enc)+2, 0, STR_BASE + off)

entries = [
    (E0, IB, IMG_SIZE, "C:\\easyanticheat_x64.dll", "easyanticheat_x64.dll", 0x000),
    (E1, NTDLL_BASE, 0x4000, "C:\\Windows\\System32\\ntdll.dll", "ntdll.dll", 0x200),
    (E2, K32_BASE, 0x4000, "C:\\Windows\\System32\\KERNEL32.dll", "KERNEL32.dll", 0x400),
    (E3, KBASE_BASE, 0x4000, "C:\\Windows\\System32\\KERNELBASE.dll", "KERNELBASE.dll", 0x600),
]
mu.mem_write(LDR + 0x10, struct.pack("<QQ", E0, E3))
mu.mem_write(LDR + 0x20, struct.pack("<QQ", E0 + 0x10, E3 + 0x10))
for idx, (e, base_a, sz, full, base_n, soff) in enumerate(entries):
    nxt = entries[(idx+1)%4][0] if idx < 3 else LDR + 0x10
    prv = entries[idx-1][0] if idx > 0 else LDR + 0x10
    mu.mem_write(e + 0x00, struct.pack("<QQ", nxt, prv))
    nxt_m = (entries[idx+1][0] + 0x10) if idx < 3 else LDR + 0x20
    prv_m = (entries[idx-1][0] + 0x10) if idx > 0 else LDR + 0x20
    mu.mem_write(e + 0x10, struct.pack("<QQ", nxt_m, prv_m))
    mu.mem_write(e + 0x30, struct.pack("<Q", base_a))
    mu.mem_write(e + 0x40, struct.pack("<I", sz))
    mu.mem_write(e + 0x48, write_ustr(soff, full))
    mu.mem_write(e + 0x58, write_ustr(soff + 0x100, base_n))

# Patch IAT too
IAT_BASE = 0x7FF850000000
mu.mem_map(IAT_BASE, 0x10000)
idx = 0
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode("latin1")
    for imp in entry.imports:
        fn = imp.name.decode("latin1") if imp.name else f"ord_{imp.ordinal}"
        addr = IAT_BASE + idx * 16
        mu.mem_write(addr, b"\xc3")
        mu.mem_write(imp.address, struct.pack("<Q", addr))
        stubs[addr] = (dll, fn)
        idx += 1

RET_ADDR = 0x00000000002FF000
mu.mem_write(RET_ADDR, b"\xc3")
mu.mem_write(STACK - 0x1000, struct.pack("<Q", RET_ADDR))

mu.reg_write(UC_X86_REG_RCX, IB)
mu.reg_write(UC_X86_REG_RDX, 1)
mu.reg_write(UC_X86_REG_R8, 0)

HEAP = [0x0000000020000000]
api_log = []
resolver_log = []

def hook_code(uc, addr, size, ud):
    if addr == 0x18001ae5a:
        rcx = uc.reg_read(UC_X86_REG_RCX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        resolver_log.append((rcx, rdx))
        print(f"  [EAC_RESOLVE] rcx=0x{rcx:x} rdx=0x{rdx:x}")
    elif addr in stubs:
        dll, fn = stubs[addr]
        rcx = uc.reg_read(UC_X86_REG_RCX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        r8 = uc.reg_read(UC_X86_REG_R8)
        ret = 1
        if fn == "GetProcessHeap":
            ret = 0x11110000
        elif fn == "HeapAlloc":
            sz = max((r8 + 0xFFF) & ~0xFFF, 0x1000)
            base = HEAP[0]
            HEAP[0] += sz + 0x1000
            uc.mem_map(base, sz)
            ret = base
        elif fn == "VirtualAlloc":
            sz = max((rdx + 0xFFF) & ~0xFFF, 0x1000)
            base = HEAP[0]
            HEAP[0] += sz + 0x1000
            uc.mem_map(base, sz)
            ret = base
        elif fn == "GetCurrentProcessId":
            ret = 0x1000
        elif fn == "GetCurrentThreadId":
            ret = 0x1004
        api_log.append(f"{dll}!{fn}")
        uc.reg_write(UC_X86_REG_RAX, ret)
    elif addr == RET_ADDR:
        print(f"[+] DllMain returned! RAX=0x{uc.reg_read(UC_X86_REG_RAX):x}")
        uc.emu_stop()

def hook_mem(uc, acc, addr, sz, val, ud):
    print(f"[MEM_ERR] acc={acc} addr=0x{addr:x} size={sz} rip=0x{uc.reg_read(UC_X86_REG_RIP):x}")
    return False

mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=0x18001ae5a, end=0x18001ae5e)
mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=NTDLL_BASE, end=KBASE_BASE + 0x10000)
mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=IAT_BASE, end=IAT_BASE + 0x10000)
mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=RET_ADDR, end=RET_ADDR + 4)
mu.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, hook_mem)

try:
    mu.emu_start(IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint, RET_ADDR, count=5000000)
except Exception as e:
    print(f"[!] Stopped: {e} @ RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")

print(f"[*] API calls ({len(api_log)}): {api_log[:30]}")
