import struct

def compute_eac_mod_hash(seed, name):
    # From 0x18001ae63..0x18001af9d
    mask = 0xFFFFFFFFFFFFFFFF
    r8 = (seed * 0x61c8864680b583eb) & mask
    cl = (r8 >> 0x3c) & 0xFF
    r11 = ((r8 >> 0x20) >> cl) ^ r8
    r11 = (r11 * 0x61c8864680b583eb) & mask
    r11 = (r11 ^ seed) & mask

    rdx = (((0x7125e1db5e4ac51e * r11) & mask) ^ 0x93296ebe53110e55) & mask
    r8m = (((0x3a28f3434c034a98 * r11) & mask) ^ 0x88c5b2a5756c1f73) & mask
    rax_a = (0x92cf67394c906920 * r11) & mask
    r9 = (((0xb704589c7dc4cf68 * r11) & mask) ^ 0x68b98b595d323141) & mask
    r10 = (0x512d316be8d469fe * r11) & mask
    r11_k = (0x9c47b1ebc5c91da0 ^ rax_a) & mask
    step = ((r9 * 2) & mask) // 2  # number of uint16s per char = r9

    # Hash UTF-16LE chars
    rbx = rdx
    r14 = rdx
    for ch in name:
        bp = ord(ch)
        rbx = bp
        rbx ^= r14
        rbx = (rbx * r8m) & mask
        rbx ^= r11_k
        r14 = rbx
    rbx ^= r10
    return rbx, r9

seed = 0x57c3d5d711492790
target = 0x658e95fa5379efab
for cand in [
    "ntdll.dll", "NTDLL.DLL", "kernel32.dll", "KERNEL32.DLL", "KERNEL32.dll",
    "kernelbase.dll", "KERNELBASE.dll", "KERNELBASE.DLL", "advapi32.dll",
    "win32u.dll", "ucrtbase.dll", "msvcrt.dll", "user32.dll", "bcrypt.dll",
    "easyanticheat_x64.dll", "EasyAntiCheat_EOS.sys", "FortniteClient-Win64-Shipping.exe"
]:
    h, r9 = compute_eac_mod_hash(seed, cand)
    if h == target:
        print(f"[MATCH!] '{cand}' -> 0x{h:016x} (step={r9})")
    else:
        print(f"  '{cand:25s}' -> 0x{h:016x} (step={r9})")
