import os, struct, pefile, unicorn
from unicorn.x86_const import *

SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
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

STACK = 0x0000000002000000
mu.mem_map(STACK - 0x40000, 0x80000)
mu.reg_write(UC_X86_REG_RSP, STACK - 0x1000)

# Fake DRIVER_OBJECT + UNICODE_STRING
DRV = 0x0000000003000000
REG = 0x0000000003002000
mu.mem_map(DRV, 0x10000)
reg_str = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\EasyAntiCheat_EOSSys".encode("utf-16le")
mu.mem_write(REG + 0x20, reg_str + b"\x00\x00")
mu.mem_write(REG, struct.pack("<HHQ", len(reg_str), len(reg_str) + 2, REG + 0x20))
mu.reg_write(UC_X86_REG_RCX, DRV)
mu.reg_write(UC_X86_REG_RDX, REG)

RET = 0x0000000005000000
mu.mem_map(RET, 0x1000)
mu.mem_write(RET, b"\xc3")
mu.mem_write(STACK - 0x1000, struct.pack("<Q", RET))

# Log calls to 0x1401bf566 and .data writes
resolver_calls = []
def hook_code(uc, addr, size, ud):
    if addr == 0x1401bf566:
        rsp = uc.reg_read(UC_X86_REG_RSP)
        ret_site = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        rcx = uc.reg_read(UC_X86_REG_RCX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        r8 = uc.reg_read(UC_X86_REG_R8)
        resolver_calls.append((ret_site - 5, rcx, rdx, r8))
        print(f"  [RESOLVER] site=0x{ret_site-5:x} rcx=0x{rcx:016x} rdx=0x{rdx:016x} r8=0x{r8:016x}")
    elif addr == 0x1401bf605 or addr == 0x1401bf644:
        r10_or_r8 = uc.reg_read(UC_X86_REG_R10 if addr == 0x1401bf605 else UC_X86_REG_R8)
        print(f"    -> internal helper @ 0x{addr:x} target=0x{r10_or_r8:x}")
    elif addr == RET:
        uc.emu_stop()

def hook_mem(uc, access, addr, size, val, ud):
    print(f"  [MEM_ERR] access={access} addr=0x{addr:x} rip=0x{uc.reg_read(UC_X86_REG_RIP):x}")
    return False

mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=0x1401bf566, end=0x1401bf664)
mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=RET, end=RET + 4)
mu.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, hook_mem)

print("[*] Running DriverEntry (0x14026aeb8)...")
try:
    mu.emu_start(0x14026aeb8, RET, count=15000000)
except Exception as e:
    print(f"[!] Stopped: {e}, RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")

print(f"[*] Final RAX=0x{mu.reg_read(UC_X86_REG_RAX):x}")
for va, name in [(0x140307fe0, "tbl_0x307fe0"), (0x140304298, "fn_0x304298"), (0x1403042a0, "fn_0x3042a0")]:
    val = struct.unpack("<Q", mu.mem_read(va, 8))[0]
    print(f"  {name} (0x{va:x}) = 0x{val:016x}")
