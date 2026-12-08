"""Εκτιμά το πλάτος (σε pixels) μιας εικόνας μέσα σε ωμή μνήμη με αυτοσυσχέτιση:
αν η εικόνα έχει πλάτος W, κάθε γραμμή μοιάζει με την επόμενη, δηλαδή τα pixels
σε απόσταση W μοιάζουν μεταξύ τους.
Χρήση: python find_width.py 2424.dmp 0x5c0000
"""
import sys

import numpy as np

path, off = sys.argv[1], int(sys.argv[2], 16)
raw = np.fromfile(path, np.uint8, count=0xC0000, offset=off).reshape(-1, 4)
dark = (raw[:, :3].astype(int).sum(1) < 600).astype(float)  # "σκούρα" pixels (μολύβι)
dark -= dark.mean()
scores = sorted(((dark[:-w] * dark[w:]).mean(), w) for w in range(300, 2000))[::-1]
for score, w in scores[:5]:
    print(f"width={w:5d}  score={score:.4f}")
