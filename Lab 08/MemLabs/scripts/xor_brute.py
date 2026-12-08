"""Δοκιμάζει όλα τα κλειδιά XOR ενός byte (0-255) σε hex συμβολοσειρά.
Χρήση: python xor_brute.py 335d366f5d6031767631707f
"""
import sys

data = bytes.fromhex(sys.argv[1])
for key in range(256):
    out = bytes(b ^ key for b in data)
    if all(32 <= b < 127 for b in out):  # μόνο εκτυπώσιμα αποτελέσματα
        print(f"key={key:3d}  {out.decode()}")
