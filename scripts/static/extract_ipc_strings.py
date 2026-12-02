import os
import re
import pefile

SYS_PATH = r"T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
SVC_EXE = r"T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.exe"
UNPACKED_DLL = r"T:\EAC Reversal\Analysis\Unpacked_EAC\easyanticheat_x64.unpacked.dll"

with open(SVC_EXE, "rb") as f:
    svc_raw = f.read()

print("=== EasyAntiCheat_EOS.exe Pipe / Device / Registry / URL Strings ===")
svc_ascii = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", svc_raw)]
svc_u16 = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", svc_raw)]
for s in sorted(set(svc_ascii + svc_u16)):
    sl = s.lower()
    if any(k in sl for k in ("\\\\.\\", "\\\\.\\pipe", "\\device\\", "system\\currentcontrolset", "software\\", "https://", "http://", "ioctl", "easyanticheat_eos")):
        print(f"  {s[:150]}")

print("\n=== easyanticheat_x64.unpacked.dll Pipe / Device / URL / Diagnostic Strings ===")
with open(UNPACKED_DLL, "rb") as f:
    eac_raw = f.read()
eac_ascii = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", eac_raw)]
eac_u16 = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", eac_raw)]
for s in sorted(set(eac_ascii + eac_u16)):
    sl = s.lower()
    if any(k in sl for k in ("\\\\.\\", "\\device\\", "https://", "http://", "self_check", "telemetry", "report", "banned", "violation", "kernel", "hypervisor", "dma", "pci")):
        if len(s) < 160:
            print(f"  {s}")
