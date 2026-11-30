"""Original synthetic images for the FIVE/NINE scenario (no artwork from the TV series is reproduced)."""
import random
from PIL import Image, ImageDraw, ImageFilter
from gen_content import font


def synth(kind):
    rnd = random.Random(kind)
    if kind == "visitor_badge":
        im = Image.new("RGB", (1024, 640), (40, 36, 34))
        d = ImageDraw.Draw(im)
        d.rounded_rectangle((70, 60, 954, 580), 24, fill=(238, 238, 232), outline=(90, 90, 90), width=4)
        d.rectangle((70, 60, 954, 145), fill=(52, 58, 64))
        d.text((100, 82), "STEEL MOUNTAIN  //  SECURE DATA STORAGE", font=font(36, True), fill=(235, 235, 235))
        d.rectangle((110, 180, 330, 470), fill=(150, 150, 150))
        d.text((135, 300), "NO PHOTO\nON FILE", font=font(28, True), fill=(60, 60, 60))
        d.text((370, 185), "VISITOR", font=font(64, True), fill=(180, 20, 20))
        d.text((370, 270), "SEPIOL, SAM", font=font(46, True), fill=(20, 20, 20))
        d.text((370, 335), "Host: B. Rolls (Facilities)", font=font(28), fill=(40, 40, 40))
        d.text((370, 380), "Escort required - Floors 1-2 only", font=font(28), fill=(40, 40, 40))
        d.text((370, 425), "ID: SM-V-0428-0117   DATE: 04/28/2015", font=font(26, True), fill=(20, 20, 20))
        for x in range(370, 900, 8):
            d.rectangle((x, 490, x + rnd.choice((2, 3, 4)), 545), fill=(0, 0, 0))
        return im.rotate(3, expand=True, fillcolor=(40, 36, 34)).filter(ImageFilter.GaussianBlur(0.7))
    if kind == "manifesto":
        im = Image.new("RGB", (1280, 720), (0, 0, 0))
        d = ImageDraw.Draw(im)
        for y in range(0, 720, 3):
            d.line((0, y, 1280, y), fill=(0, 12, 0))
        lines = ["> fsociety :: draft broadcast v3", "", "  they own the debt. we own the backups.",
                 "  on day zero every ledger E Corp keeps goes dark at once.", "  no names. no faces. no leaders.",
                 "  the paper trail ends where the tape ends.", "", "> status: WAITING FOR STEEL MOUNTAIN", "> _"]
        for i, t in enumerate(lines):
            d.text((60, 60 + i * 64), t, font=font(38, i in (0, 7)), fill=(40, 255, 90) if i in (0, 7, 8) else (200, 255, 210))
        return im.filter(ImageFilter.GaussianBlur(0.5))
    if kind == "floorplan":
        im = Image.new("RGB", (1400, 900), (246, 246, 240))
        d = ImageDraw.Draw(im)
        blue, red, blk = (30, 60, 160), (200, 20, 30), (25, 25, 25)
        d.text((40, 25), "SM-NY1  Floor 2  (sketch from tour 04/28)", font=font(40, True), fill=blk)
        rooms = [(60, 120, 520, 420, "TAPE VAULT B\n(E Corp racks 7-12)"), (560, 120, 900, 420, "TAPE VAULT C"),
                 (940, 120, 1340, 420, "CLIMATE CTRL\n(HVAC / thermostat\n controller)"), (60, 470, 640, 840, "LOBBY / ESCORT DESK"),
                 (680, 470, 1340, 840, "CORRIDOR - restroom - cleaning closet")]
        for x1, y1, x2, y2, t in rooms:
            d.rectangle((x1, y1, x2, y2), outline=blue, width=5)
            d.multiline_text((x1 + 18, y1 + 18), t, font=font(30, True), fill=blue)
        d.ellipse((1150, 330, 1230, 400), outline=red, width=6)
        d.text((990, 430), "Pi goes here (behind panel)", font=font(28, True), fill=red)
        d.line((1190, 400, 1190, 470), fill=red, width=5)
        d.text((720, 760), "x = cameras (4)   escort leaves at restroom!", font=font(28), fill=red)
        for x, y in ((700, 500), (1300, 500), (90, 500), (520, 150)):
            d.text((x, y), "x", font=font(40, True), fill=red)
        return im.filter(ImageFilter.GaussianBlur(0.4))
    if kind == "whiteboard":
        im = Image.new("RGB", (1400, 900), (244, 244, 236))
        d = ImageDraw.Draw(im)
        blue, red, blk = (30, 60, 200), (200, 30, 40), (20, 20, 20)
        d.text((60, 40), "DAY ZERO  //  05.09", font=font(56, True), fill=blk)
        boxes = [(70, 170, "ARCADE\n(us)"), (410, 170, "STEEL MTN\nPi -> HVAC"), (760, 170, "E Corp\nbackup tapes"), (1100, 170, "E Corp\nprimary DCs")]
        for x, y, t in boxes:
            d.rectangle((x, y, x + 250, y + 140), outline=blue, width=5)
            d.multiline_text((x + 18, y + 30), t, font=font(32, True), fill=blue)
        for x1, x2 in ((320, 410), (660, 760), (1010, 1100)):
            d.line((x1, 240, x2, 240), fill=red, width=6)
            d.polygon([(x2, 240), (x2 - 20, 228), (x2 - 20, 252)], fill=red)
        notes = ["1. Pi in place (Sam Sepiol tour 04/28)", "2. DA does the encryption stage - WR said yes",
                 "3. CS30 log -> points at COLBY, not us", "4. T.W. wants in?? do NOT trust", "5. after: wipe arcade box, PS history, hosts"]
        for i, n in enumerate(notes):
            d.text((90, 400 + i * 70), n, font=font(36), fill=red if "COLBY" in n or "wipe" in n else blk)
        return im.filter(ImageFilter.GaussianBlur(0.4))
    if kind == "sdcard":
        im = Image.new("RGB", (1280, 853), (60, 46, 38))
        d = ImageDraw.Draw(im)
        for i in range(0, 1280, 7):
            d.line((i, 0, i - 260, 853), fill=(70 + (i // 7) % 8, 52, 42))
        d.rounded_rectangle((430, 300, 850, 520), 22, fill=(25, 25, 28))
        d.rectangle((850, 350, 940, 470), fill=(185, 185, 190))
        d.text((470, 320), "Transcend", font=font(42, True), fill=(230, 60, 60))
        d.rectangle((470, 400, 700, 450), fill=(250, 250, 235))
        d.text((482, 404), "STLMTN", font=font(38, True), fill=(10, 10, 10))
        d.text((60, 770), "microSD 16GB - raspbian + thermo", font=font(30), fill=(150, 140, 130))
        return im.filter(ImageFilter.GaussianBlur(1.0))
    raise ValueError(kind)
