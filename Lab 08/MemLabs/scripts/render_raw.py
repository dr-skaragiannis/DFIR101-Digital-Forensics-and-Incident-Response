"""Αποδίδει ωμή μνήμη διεργασίας ως εικόνα 32-bit BGRA (όπως το GIMP "Raw image data").
Χρήση: python render_raw.py <dump> <offset-hex> <width> <height> <out.png> [flip]
  flip : αναστροφή κατακόρυφα (τα Windows DIB bitmaps αποθηκεύονται "ανάποδα")
Παράδειγμα: python render_raw.py 2424.dmp 0x5c0000 615 1100 paint.png
"""
import sys

import numpy as np
from PIL import Image, ImageOps

path, off, w, h, out = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
pix = np.fromfile(path, np.uint8, count=w * h * 4, offset=off).reshape(h, w, 4)
img = Image.fromarray(pix[:, :, [2, 1, 0]])  # BGRA -> RGB
if len(sys.argv) > 6 and sys.argv[6] == "flip":
    img = ImageOps.flip(img)
img.save(out)
print(f"[+] {out}: {w}x{h} pixels από offset {hex(off)}")
