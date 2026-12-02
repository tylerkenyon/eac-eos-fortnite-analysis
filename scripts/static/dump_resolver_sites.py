import os, struct, pefile, capstone

# Dump the 26 callers of 0x1401bf566 with their exact rcx hash, .data cells, and post-call mul/xor constants!
SYS_PATH = r"T:\EAC Reversal\samples\01_Service_and_Driver\EasyAntiCheat_EOS.sys"
pe = pefile.PE(SYS_PATH, fast_load=False)
with open(SYS_PATH, "rb") as f:
    raw = f.read()
IB = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

text = pe.sections[0]
tdata = text.get_data()
tva = text.VirtualAddress
target_rva = 0x1bf566

# Also find ALL calls to 0x1401bf566 across Section 7!
sec7 = pe.sections[7]
s7data = sec7.get_data()
s7va = sec7.VirtualAddress

all_sites = []
for sec_name, data, va in [(".text", tdata, tva), ("sec7", s7data, s7va)]:
    for i in range(len(data) - 5):
        if data[i] == 0xE8:
            rel = struct.unpack_from("<i", data, i + 1)[0]
            if va + i + 5 + rel == target_rva:
                all_sites.append((sec_name, IB + va + i))

print(f"Total direct calls to 0x1401bf566: {len(all_sites)} (.text={sum(1 for s,_ in all_sites if s=='.text')}, sec7={sum(1 for s,_ in all_sites if s=='sec7')})")

for sec_name, call_va in all_sites[:30]:
    off = pe.get_offset_from_rva(call_va - IB)
    pre = list(md.disasm(raw[off-40:off], call_va - 40))
    post = list(md.disasm(raw[off+5:off+45], call_va + 5))
    rcx_imm = None
    rdx_rip = None
    r8_rip = None
    for insn in pre:
        if insn.mnemonic == "movabs" and insn.op_str.startswith("rcx, "):
            rcx_imm = insn.op_str.split(", ")[1]
        elif insn.mnemonic == "mov" and "rip" in insn.op_str:
            if insn.op_str.startswith("rdx, "):
                rdx_rip = insn.op_str
            elif insn.op_str.startswith("r8, "):
                r8_rip = insn.op_str
    mul_imm = None
    xor_imm = None
    for insn in post[:6]:
        if insn.mnemonic == "movabs" and insn.op_str.startswith("rcx, "):
            mul_imm = insn.op_str.split(", ")[1]
        elif insn.mnemonic == "movabs" and insn.op_str.startswith("rax, "):
            xor_imm = insn.op_str.split(", ")[1]
    print(f"  [{sec_name}] 0x{call_va:x}: rcx={rcx_imm} | mul={mul_imm} xor={xor_imm}")
