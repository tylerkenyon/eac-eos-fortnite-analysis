"""
deobfuscate_sys.py - Generate readable deobfuscated artifacts for EasyAntiCheat_EOS.sys:
  1. samples/Unpacked_EAC/EasyAntiCheat_EOS.deobf.sys
     - Rewrites all Section 7 indirect image-base jumps:
         * mov eax, imm32; add rax, [r12+0x60]; jmp rax  (9,511+ sites)
         * add rax, imm32; jmp rax                         (1,145+ sites)
       into direct `jmp rel32` (0xE9) + NOPs so IDA/Ghidra/Binary Ninja recover the full CFG.
  2. samples/Unpacked_EAC/EasyAntiCheat_EOS.deobf.asm
     - Clean, human-readable x86-64 assembly listing with virtual-register annotations
       (e.g., [r12+0x60] -> ImageBase, [r12+0x18] -> vRAX, save_ctx/restore_ctx labels,
       resolved jump targets, and 0x1401bf566 API resolver call-site annotations).
"""
import os
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = r"T:\EAC Reversal"
SYS_PATH = os.path.join(ROOT, "samples", "01_Service_and_Driver", "EasyAntiCheat_EOS.sys")
OUT_DIR = os.path.join(ROOT, "samples", "Unpacked_EAC")
OUT_SYS = os.path.join(OUT_DIR, "EasyAntiCheat_EOS.deobf.sys")
OUT_ASM = os.path.join(OUT_DIR, "EasyAntiCheat_EOS.deobf.asm")

R12_SLOTS = {
    0x08: "vRFLAGS",
    0x10: "vXMM13",
    0x18: "vRAX",
    0x28: "vXMM1",
    0x38: "vR14",
    0x40: "vXMM0",
    0x50: "vR8",
    0x58: "vXMM15",
    0x60: "ImageBase(0x140000000)",
    0x70: "vR10",
    0x78: "vXMM7",
    0x88: "vXMM4",
    0x98: "vR11",
    0xa0: "vR13",
    0xa8: "vR9",
    0xb0: "vXMM9",
    0xc0: "vXMM10",
    0xd0: "vXMM8",
    0xe0: "vXMM6",
    0xf0: "vXMM3",
    0x100: "vRSI",
    0x108: "vXMM2",
    0x118: "vXMM11",
    0x128: "vR12_orig",
    0x130: "vRBP",
    0x138: "vXMM5",
    0x148: "vRDX",
    0x150: "vRDI",
    0x158: "vRBX",
    0x160: "vR15",
    0x168: "vRCX",
    0x170: "vXMM14",
    0x180: "vXMM12",
    0x190: "vRSP_or_HandlerKey",
}

KNOWN_LABELS = {
    0x14026aeb8: "DriverEntry",
    0x14026ae88: "__security_init_cookie",
    0x1401fd1a9: "DriverEntry_CageDispatch",
    0x140449896: "Bridge_DriverEntry",
    0x140379005: "save_ctx",
    0x14037912d: "restore_ctx",
    0x1401bf566: "ResolveKernelApi_SplitMix64",
    0x1400c54e0: "InitDataTables_1",
    0x140165ea0: "InitDataTables_2",
    0x14021765f: "InitDataTables_3",
    0x14092c398: "SelfIntegrityHashLoop_Start",
    0x1401bf664: "ApiResolver_Helper2",
    0x140050c7e: "ApiResolver_Helper1",
}


def annotate_insn(insn):
    notes = []
    if insn.mnemonic in ("call", "jmp") and insn.op_str.startswith("0x"):
        tgt = int(insn.op_str, 16)
        if tgt in KNOWN_LABELS:
            notes.append(KNOWN_LABELS[tgt])
    # Annotate [r12 + 0x..]
    m = re.search(r"r12 \+ (0x[0-9a-fA-F]+|[0-9]+)", insn.op_str)
    if m:
        off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
        if off in R12_SLOTS:
            notes.append(f"[r12+0x{off:x}] == {R12_SLOTS[off]}")
    elif "r12" in insn.op_str and insn.mnemonic == "mov" and insn.op_str.endswith("r12"):
        notes.append("load ctx frame pointer")
    return (" ; " + ", ".join(notes)) if notes else ""


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(SYS_PATH, "rb") as f:
        raw = bytearray(f.read())

    pe = pefile.PE(data=bytes(raw), fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase  # 0x140000000
    sec7 = pe.sections[7]
    s7_raw = sec7.PointerToRawData
    s7_size = sec7.SizeOfRawData
    s7_va = ib + sec7.VirtualAddress

    patched_mov_add = 0
    patched_add = 0

    # Pattern 1: b8 <imm32> 49 03 44 24 60 ff e0  (12 bytes: mov eax, imm32; add rax, [r12+0x60]; jmp rax)
    s7_slice = bytes(raw[s7_raw : s7_raw + s7_size])
    for m in re.finditer(rb"\xb8(....)\x49\x03\x44\x24\x60\xff\xe0", s7_slice):
        imm = struct.unpack_from("<I", m.group(1), 0)[0]
        if 0x1000 <= imm < 0x2663000:
            off = s7_raw + m.start()
            insn_va = s7_va + m.start()
            target_va = ib + imm
            rel32 = target_va - (insn_va + 5)
            raw[off : off + 12] = b"\xe9" + struct.pack("<i", rel32) + b"\x90" * 7
            patched_mov_add += 1

    # Pattern 2: 48 05 <imm32> ff e0  (8 bytes: add rax, imm32; jmp rax)
    s7_slice = bytes(raw[s7_raw : s7_raw + s7_size])
    for m in re.finditer(rb"\x48\x05(....)\xff\xe0", s7_slice):
        imm = struct.unpack_from("<I", m.group(1), 0)[0]
        if 0x1000 <= imm < 0x2663000:
            off = s7_raw + m.start()
            insn_va = s7_va + m.start()
            target_va = ib + imm
            rel32 = target_va - (insn_va + 5)
            raw[off : off + 8] = b"\xe9" + struct.pack("<i", rel32) + b"\x90" * 3
            patched_add += 1

    with open(OUT_SYS, "wb") as f:
        f.write(raw)

    # Now build clean, readable x86-64 ASM listing from the patched binary
    pe_deobf = pefile.PE(data=bytes(raw), fast_load=True)
    img = pe_deobf.get_memory_mapped_image()
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    def dump_func(lines, title, start_va, max_insns=80, stop_on_ret=True):
        lines.append(f"\n; ===========================================================================")
        lines.append(f"; {title} @ 0x{start_va:016x}")
        lines.append(f"; ===========================================================================")
        rva = start_va - ib
        cnt = 0
        for insn in md.disasm(img[rva : rva + max_insns * 15], start_va):
            if insn.mnemonic == "nop":
                continue
            note = annotate_insn(insn)
            lines.append(f"  0x{insn.address:09x}:  {insn.mnemonic:<8s} {insn.op_str:<38s}{note}")
            cnt += 1
            if stop_on_ret and insn.mnemonic == "ret":
                break
            if cnt >= max_insns:
                break

    asm_lines = [
        "; ===========================================================================",
        "; EasyAntiCheat_EOS.sys (v3.2.0, Core.pdb) — Deobfuscated Assembly Listing",
        f"; Patched Direct Jumps in Section 7: {patched_mov_add + patched_add:,} total",
        f";   - mov eax, imm32; add rax, [r12+0x60]; jmp rax -> jmp rel32 : {patched_mov_add:,}",
        f";   - add rax, imm32; jmp rax                      -> jmp rel32 : {patched_add:,}",
        "; ===========================================================================",
    ]

    for va, title, n, stop_ret in [
        (0x14026aeb8, "DriverEntry", 40, True),
        (0x14026ae88, "__security_init_cookie", 35, True),
        (0x1401fd1a9, "DriverEntry_CageDispatch (entry bridge + CFF)", 45, False),
        (0x140449896, "Bridge_DriverEntry (deobfuscated Section 7 flow)", 40, False),
        (0x140379005, "save_ctx (serialize GPRs + RFLAGS + XMM0..15 into r12 frame)", 50, True),
        (0x14037912d, "restore_ctx (restore GPRs + XMM0..15 from r12 frame)", 55, True),
        (0x1401bf566, "ResolveKernelApi_SplitMix64 (dynamic import resolver)", 75, True),
        (0x1400c54e0, "InitDataTables_1 (.data resolver table init)", 60, False),
        (0x14092c398, "SelfIntegrityHashLoop_Start (.text SHA/MBA integrity check)", 55, False),
    ]:
        dump_func(asm_lines, title, va, max_insns=n, stop_on_ret=stop_ret)

    # Also dump all 26 callers of ResolveKernelApi_SplitMix64 with their unmasking math
    asm_lines.append("\n; ===========================================================================")
    asm_lines.append("; All 26 Dynamic Kernel API Call Sites (0x1401bf566 + Per-Site Unmasking)")
    asm_lines.append("; ===========================================================================")
    tdata = img[0x1000:0x26b000]
    for m in re.finditer(rb"\xe8", tdata):
        rva = 0x1000 + m.start()
        rel = struct.unpack_from("<i", img, rva + 1)[0]
        if rva + 5 + rel == 0x1bf566:
            call_va = ib + rva
            asm_lines.append(f"\n; --- API Call Site @ 0x{call_va:x} ---")
            for insn in md.disasm(img[rva - 28 : rva + 44], call_va - 28):
                note = annotate_insn(insn)
                asm_lines.append(f"  0x{insn.address:09x}:  {insn.mnemonic:<8s} {insn.op_str:<38s}{note}")

    with open(OUT_ASM, "w", encoding="utf-8") as f:
        f.write("\n".join(asm_lines) + "\n")

    print(f"[+] Patched {patched_mov_add + patched_add:,} indirect jumps ({patched_mov_add:,} mov+add+jmp, {patched_add:,} add+jmp)")
    print(f"[+] Wrote {OUT_SYS} ({os.path.getsize(OUT_SYS):,} bytes)")
    print(f"[+] Wrote {OUT_ASM} ({os.path.getsize(OUT_ASM):,} bytes, {len(asm_lines):,} lines)")


if __name__ == "__main__":
    main()
