import os, struct, pefile

# Inspect what EasyAntiCheat_EOS.sys 0x1401bf566 does with [0x140307fe0], [0x140304298], [0x1403042a0]
# By running Unicorn on DriverEntry with a proper GS/KPCR/KTHREAD/PsLoadedModuleList!
# Wait: earlier trace_eac_driver_full.py got RAX=0xffffffffffff because it hit an unmapped or failed check.
# Let's check what 0x140304298 and 0x1403042a0 point to after DriverEntry init!
SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw = f.read()

# Check initial disk values of 0x140307fe0, 0x140304298, 0x1403042a0
for rva in (0x307fe0, 0x304298, 0x3042a0):
    off = pe.get_offset_from_rva(rva)
    val = struct.unpack_from("<Q", raw, off)[0]
    print(f"Disk [0x{0x140000000+rva:x}] = 0x{val:016x}")
