"""DFIR101 Lab 07: decode the four task samples statically (nothing is executed).

Usage:
    python lab07_decode.py task1|task2|task3|task4 [path-to-task4.py]

The constants below are the ones shown by Ghidra / Cutter in each main() or helper
function. task4 is unpacked layer by layer from the script file itself; the final
command is printed, never run.
"""
import base64
import codecs
import re
import struct
import sys
import zlib


def le(*qwords):
    """Join little-endian integers (value, size) into the bytes they occupy on the stack."""
    return b"".join(v.to_bytes(n, "little") for v, n in qwords)


def task1():
    data = le((0x6D30737B67616C66, 8), (0x6331707375735F33, 8), (0x7274735F73753031, 8), (0x7D676E31, 4))
    print("stack string:", data.decode())


def task2():
    data = le((0x8C898F879B9D909A, 8), (0x908C91CD8FA38ECF, 8), (0xCC84A3CF, 4), (0x818E, 2))
    print("magic numbers: 0x17 =", 0x17, ", 0x539 =", 0x539, ", 0xfc =", 0xFC)
    print("encrypted    :", data.hex())
    print("xor 0xfc     :", bytes(b ^ 0xFC for b in data).decode())


def task3():
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789{}_"
    idx = [5, 11, 0, 6, 36, 17, 29, 21, 29, 17, 18, 28, 38, 28, 13, 6, 26, 13, 28, 28,
           17, 26, 13, 6, 38, 26, 25, 26, 37]
    print("loop prints  :", "".join(alphabet[i] for i in idx[:15]), "(15 of", len(idx), "indices)")
    print("whole array  :", "".join(alphabet[i] for i in idx))


def task4(path):
    src = open(path, encoding="utf-8").read()
    m = re.search(r'm = "([0-9a-f]+)"', src).group(1)
    a = re.search(r'a = "([0-9a-f]+)"', src).group(1)
    stage2 = zlib.decompress(bytes.fromhex(m + a)).decode()
    print("[stage 2] zlib, %d bytes, first line: %s" % (len(stage2), stage2.splitlines()[0]))
    parts = dict(re.findall(r"^(\w+) = '([^']*)'", stage2, re.M))
    b64 = (parts["magic"] + codecs.decode(parts["love"], "rot13") +
           parts["god"] + codecs.decode(parts["destiny"], "rot13"))
    stage3 = base64.b64decode(b64).decode()
    key = re.search(r'key = b"([^"]+)"', stage3).group(1).encode()
    ct = bytes.fromhex(re.search(r'ct = "([0-9a-f]+)"', stage3).group(1))
    print("[stage 3] base64 + rot13 -> Python code that uses AES.new(...) and os.system(...)")
    print("          key =", key.decode(), " ciphertext =", len(ct), "bytes")
    try:
        from Crypto.Cipher import AES  # pip install pycryptodome
    except ImportError:
        sys.exit("install pycryptodome to decrypt the last stage")
    plain = AES.new(key, AES.MODE_ECB).decrypt(ct)
    pad = plain[-1]
    print("[stage 4] AES-128-ECB, PKCS#7 padding of", pad, "bytes removed")
    print("          command that os.system() would run:", plain[:-pad].decode())


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    t = sys.argv[1]
    if t == "task4":
        task4(sys.argv[2] if len(sys.argv) > 2 else "tasks/task4.py")
    else:
        {"task1": task1, "task2": task2, "task3": task3}[t]()
