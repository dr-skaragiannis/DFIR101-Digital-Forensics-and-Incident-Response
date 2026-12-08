"""Βρίσκει "stack strings": χαρακτήρες που φορτώνονται ένας-ένας με
`mov reg, imm32` και αμέσως `push reg` (x86, 32-bit).
Χρήση: python stack_strings.py NOTEPAD.EXE
"""
import re
import sys

data = open(sys.argv[1], "rb").read()
# B8..BF = mov eax..edi, imm32 / 50..57 = push eax..edi (ίδιος καταχωρητής)
pattern = re.compile(rb"([\xb8-\xbf])([\x20-\x7e])\x00\x00\x00([\x50-\x57])", re.S)
chars, last = [], None
for m in pattern.finditer(data):
    if m.group(3)[0] - 0x50 != m.group(1)[0] - 0xB8:
        continue
    if last is not None and m.start() - last > 16:
        chars.append(" | ")  # νέα ομάδα
    chars.append(chr(m.group(2)[0]))
    last = m.end()
print("".join(chars))
