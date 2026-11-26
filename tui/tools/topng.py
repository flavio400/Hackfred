#!/usr/bin/env python3
# uso: topng.py spans.json out.png  — disegna i frame catturati con i colori reali
import json, sys
from PIL import Image, ImageDraw, ImageFont
d = json.load(open(sys.argv[1]))
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
size = 15
f = ImageFont.truetype(FONT, size); fb = ImageFont.truetype(BOLD, size)
cw = int(f.getlength("M")) ; ch = size + 5
cols = max(sum(len(sp["t"]) for sp in line) for line in d)
img = Image.new("RGB", (cw * cols, ch * len(d)), "#000000")
dr = ImageDraw.Draw(img)
for y, line in enumerate(d):
    x = 0
    for sp in line:
        t = sp["t"]
        dr.rectangle([x * cw, y * ch, (x + len(t)) * cw, (y + 1) * ch], fill=sp["b"])
        font = fb if sp["a"] & 1 else f
        for i, c in enumerate(t):
            if c != " ":
                dr.text(((x + i) * cw, y * ch + 1), c, fill=sp["f"], font=font)
        x += len(t)
img.save(sys.argv[2])
