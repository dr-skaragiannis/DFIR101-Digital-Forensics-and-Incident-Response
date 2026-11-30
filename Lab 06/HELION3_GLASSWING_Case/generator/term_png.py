"""Render a command + its captured output as a terminal-style PNG (no desktop interaction)."""
import sys
from PIL import Image, ImageDraw, ImageFont

cmd_file, out_file, png = sys.argv[1:4]
cmd = open(cmd_file, encoding="utf-8").read().rstrip("\n").split("\n")
out = open(out_file, encoding="utf-8", errors="replace").read().rstrip("\n").split("\n")
try:
    f = ImageFont.truetype("consola.ttf", 16)
except OSError:
    f = ImageFont.load_default()
lines = [("PS> " + c if i == 0 else "    " + c, (249, 241, 165)) for i, c in enumerate(cmd)] + [(l, (204, 204, 204)) for l in out]
lines = [(t[:200], c) for t, c in lines]
w = max(400, int(max(f.getlength(t) for t, _ in lines)) + 40)
h = 24 * len(lines) + 30
im = Image.new("RGB", (w, h), (12, 12, 12))
d = ImageDraw.Draw(im)
for i, (t, c) in enumerate(lines):
    d.text((16, 14 + 24 * i), t, font=f, fill=c)
im.save(png)
print(png, im.size)
