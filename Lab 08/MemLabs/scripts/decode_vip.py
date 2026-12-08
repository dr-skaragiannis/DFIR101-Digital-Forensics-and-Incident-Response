"""Αντιστρέφει το evilscript.py του Lab 3: base64-decode και μετά XOR με 3.
Χρήση: python decode_vip.py am1gd2V4M20wXGs3b2U=
"""
import base64
import sys

raw = base64.b64decode(sys.argv[1])
print("base64 ->", raw)
print("xor 3  ->", "".join(chr(b ^ 3) for b in raw))
