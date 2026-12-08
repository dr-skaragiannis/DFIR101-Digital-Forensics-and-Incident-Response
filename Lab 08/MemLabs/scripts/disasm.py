"""Αποσυμβολομετάφραση (disassembly) x86-32 από ένα RVA ενός PE αρχείου.
Χρήση: python disasm.py NOTEPAD.EXE 0x74bb 20      (pip install pefile capstone)
"""
import sys

import capstone
import pefile

pe = pefile.PE(sys.argv[1])
rva, count = int(sys.argv[2], 16), int(sys.argv[3])
base = pe.OPTIONAL_HEADER.ImageBase
code = pe.get_memory_mapped_image()[rva:rva + count * 8]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for n, ins in enumerate(md.disasm(code, base + rva)):
    if n == count:
        break
    note = ""
    if ins.mnemonic == "mov" and ins.op_str.split(", ")[-1].startswith("0x"):
        val = int(ins.op_str.split(", ")[-1], 16)
        if 0x20 <= val < 0x7F:
            note = f"   ; '{chr(val)}'"
    print(f"{ins.address:08x}  {ins.bytes.hex():<12} {ins.mnemonic:<5} {ins.op_str}{note}")
