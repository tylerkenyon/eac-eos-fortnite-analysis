import pefile
import struct
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

DRV_PATH = r"T:\EAC Reversal\01_Service_and_Driver\EasyAntiCheat_EOS.sys"

def main():
    pe = pefile.PE(DRV_PATH, fast_load=False)
    data = pe.get_memory_mapped_image()
    base = pe.OPTIONAL_HEADER.ImageBase

    pdata_sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".pdata"][0]
    pdata = pdata_sec.get_data()

    text_funcs, sec7_funcs, other_funcs = [], [], []
    for i in range(0, len(pdata) - 11, 12):
        begin, end, unwind = struct.unpack_from("<III", pdata, i)
        if begin == 0 and end == 0:
            continue
        if 0x1000 <= begin < 0x26b000:
            text_funcs.append((begin, end, unwind))
        elif 0x379000 <= begin < 0x2652000:
            sec7_funcs.append((begin, end, unwind))
        else:
            other_funcs.append((begin, end, unwind))

    print(f"[+] .pdata total: {len(text_funcs) + len(sec7_funcs) + len(other_funcs)}")
    print(f"    .text  funcs: {len(text_funcs)} (0x{text_funcs[0][0]:x} .. 0x{text_funcs[-1][1]:x})")
    print(f"    sec7   funcs: {len(sec7_funcs)} (0x{sec7_funcs[0][0]:x} .. 0x{sec7_funcs[-1][1]:x})")
    print(f"    other  funcs: {len(other_funcs)}")

    # Find rel32 calls/jmps from .text into sec7
    text_to_sec7 = []
    for rva in range(0x1000, 0x26ae00):
        b = data[rva]
        if b in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", data, rva + 1)[0]
            tgt = rva + 5 + rel
            if 0x379000 <= tgt < 0x2652000:
                text_to_sec7.append((rva, b, tgt))

    print(f"\n[+] .text -> sec7 rel32 transitions: {len(text_to_sec7)}")
    for rva, op, tgt in text_to_sec7[:20]:
        kind = "call" if op == 0xE8 else "jmp "
        print(f"    0x{rva:06x}: {kind} 0x{tgt:x}")

    # Find all native->VM bridge trampolines in sec7:
    # Pattern: 48 8d 64 24 40 ff ... or lea rsp, [rsp - 0x1c0] (48 8d a4 24 40 fe ff ff)
    bridges = [0x379000 + m.start() for m in re.finditer(rb"\x48\x8d\xa4\x24\x40\xfe\xff\xff\xe8", data[0x379000:0x2652000])]
    print(f"\n[+] Cage entry bridges (lea rsp, [rsp-0x1c0]; call save_ctx): {len(bridges)}")
    for b_rva in bridges[:15]:
        print(f"    0x{b_rva:06x} (VA 0x{base + b_rva:x})")

    # Find all VM-to-native call gates (lea rsp, [rsp+0x1c0]; call qword ptr [rsp+8])
    call_gates = [0x379000 + m.start() for m in re.finditer(rb"\x48\x8d\xa4\x24\xc0\x01\x00\x00\xff\x54\x24\x08", data[0x379000:0x2652000])]
    print(f"\n[+] VM->native call gates (call [rsp+8]): {len(call_gates)}")
    for g_rva in call_gates[:15]:
        print(f"    0x{g_rva:06x} (VA 0x{base + g_rva:x})")

    # Find native callback veneers in .text (functions in .text that jump straight to sec7)
    veneers = []
    for begin, end, _ in text_funcs:
        if end - begin <= 0x40:
            chunk = data[begin:end]
            for i in range(len(chunk) - 5):
                if chunk[i] == 0xE9:
                    rel = struct.unpack_from("<i", chunk, i + 1)[0]
                    tgt = begin + i + 5 + rel
                    if 0x379000 <= tgt < 0x2652000:
                        veneers.append((begin, end - begin, tgt))
                        break
    print(f"\n[+] Short .pdata callback/dispatch veneers jumping to sec7: {len(veneers)}")
    for v_rva, sz, tgt in veneers[:20]:
        print(f"    0x{v_rva:06x} (size 0x{sz:x}) -> jmp 0x{tgt:x}")

if __name__ == "__main__":
    main()
