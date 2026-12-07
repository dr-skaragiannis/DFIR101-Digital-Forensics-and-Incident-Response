"""Static decoders for the FIVE/NINE malware-analysis lab (DFIR101 Lab 07).

  python fivenine_decode.py xor <file> <key>             find strings hidden with a one-byte XOR key
  python fivenine_decode.py arm <hex>                    invert the arm-code check of fuxsocy_cfg.exe
  python fivenine_decode.py rc4 <file> <va> <len> <key>  RC4-decrypt <len> bytes at virtual address <va>

Values such as the key, the check array, the address and the length come from your own
analysis in Cutter or Ghidra. Nothing here runs the sample.
"""
import re
import sys

import pefile


def read_va(path, va, size):
    pe = pefile.PE(path, fast_load=True)
    return pe.get_data(va - pe.OPTIONAL_HEADER.ImageBase, size)


def xor_strings(path, key, min_len=6):
    data = open(path, "rb").read()
    dec = bytes(b ^ key for b in data)
    pe = pefile.PE(path, fast_load=True)
    seen = set()
    # an encoded string ends with the key byte itself, which decodes to 0x00
    for m in re.finditer(rb"[\x20-\x7e]{%d,}\x00" % min_len, dec):
        text = m.group()[:-1].decode()
        pad = chr(key)                      # zero padding in front decodes to chr(key)
        cut = text.rfind(pad * 2)
        start = m.start() + (cut + 2 if cut >= 0 else 0)
        text = text[cut + 2:] if cut >= 0 else text
        start += len(text) - len(text.lstrip(pad))
        text = text.lstrip(pad)
        if len(text) < min_len or text in seen or not re.search(r"[A-Za-z0-9]{3}", text):
            continue
        seen.add(text)
        va = pe.get_rva_from_offset(start) + pe.OPTIONAL_HEADER.ImageBase
        print(f"0x{va:x}  {text}")


def arm(hexstr):
    chk = bytes.fromhex(hexstr)
    print("".join(chr(b ^ ((0x33 + i * 7) & 0xFF)) for i, b in enumerate(chk)))


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "xor":
        xor_strings(sys.argv[2], int(sys.argv[3], 0))
    elif cmd == "arm":
        arm(sys.argv[2])
    elif cmd == "rc4":
        path, va, size, key = sys.argv[2], int(sys.argv[3], 0), int(sys.argv[4], 0), sys.argv[5]
        print(rc4(key.encode(), read_va(path, va, size)).decode(errors="replace"), end="")
    else:
        print(__doc__)
