"""Εμφανίζει την κεφαλίδα ενός PNG και διορθώνει το όνομα του πρώτου chunk σε 'IHDR'.
Χρήση: python fix_png.py flag_.png flag_fixed.png
"""
import sys

src, dst = sys.argv[1], sys.argv[2]
data = bytearray(open(src, "rb").read())
print("magic :", data[:8].hex(" "))
print("chunk :", bytes(data[12:16]), "(πρέπει να είναι b'IHDR')")
data[12:16] = b"IHDR"
open(dst, "wb").write(data)
print("saved :", dst)
