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
TLS_ARR = 0x0000000000530000
TLS_SLOT = 0x0000000000540000
mu.mem_map(TEB, 0x50000)
mu.reg_write(UC_X86_REG_GS_BASE, TEB)
mu.mem_write(TEB + 0x30, struct.pack("<Q", TEB))
mu.mem_write(TEB + 0x40, struct.pack("<Q", 0x1000))      # PID
mu.mem_write(TEB + 0x48, struct.pack("<Q", 0x1004))      # TID
mu.mem_write(TEB + 0x58, struct.pack("<Q", TLS_ARR))     # ThreadLocalStoragePointer
mu.mem_write(TLS_ARR, struct.pack("<Q", TLS_SLOT))
mu.mem_write(TEB + 0x60, struct.pack("<Q", PEB))
mu.mem_write(PEB + 0x10, struct.pack("<Q", IB))
mu.mem_write(PEB + 0x18, struct.pack("<Q", LDR))

# Patch IAT
STUB_BASE = 0x00007FF850000000
mu.mem_map(STUB_BASE, 0x10000)
iat_stubs = {}
idx = 0
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode("latin1")
    for imp in entry.imports:
        fn = imp.name.decode("latin1") if imp.name else f"ord_{imp.ordinal}"
        addr = STUB_BASE + idx * 16
        mu.mem_write(addr, b"\xc3")
        mu.mem_write(imp.address, struct.pack("<Q", addr))
        iat_stubs[addr] = (dll, fn)
        idx += 1

RET_ADDR = 0x00000000002FF000
mu.mem_write(RET_ADDR, b"\xc3")
mu.mem_write(STACK - 0x1000, struct.pack("<Q", RET_ADDR))

mu.reg_write(UC_X86_REG_RCX, IB)
mu.reg_write(UC_X86_REG_RDX, 1)
mu.reg_write(UC_X86_REG_R8, 0)

def hook_div(uc, addr, size, ud):
    r8 = uc.reg_read(UC_X86_REG_R8)
    rdx = uc.reg_read(UC_X86_REG_RDX)
    rax = uc.reg_read(UC_X86_REG_RAX)
    print(f"[PRE-DIV] @ 0x{addr:x}: RAX=0x{rax:x} RDX=0x{rdx:x} R8=0x{r8:x}")
    if r8 == 0:
        print("  -> R8 is 0! Tracing why...")

def hook_mem(uc, access, addr, size, val, ud):
    print(f"[MEM_ERR] access={access} addr=0x{addr:x} rip=0x{uc.reg_read(UC_X86_REG_RIP):x}")
    return False

mu.hook_add(unicorn.UC_HOOK_CODE, hook_div, begin=0x1800144f2, end=0x1800144f5)
mu.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, hook_mem)

try:
    mu.emu_start(IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint, RET_ADDR, count=100000)
except Exception as e:
    print(f"[!] Stopped: {e}, RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")
