"""Generate all file content for the VOSS-DECK image. Returns a list of entries via build()."""
import base64, email.utils, hashlib, io, json, os, random, sqlite3, struct, tempfile, textwrap, zipfile
import datetime as dt
from email.mime.application import MIMEApplication
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import piexif
from PIL import Image, ImageDraw, ImageFilter, ImageFont
from story import *

random.seed(509)
ENTRIES = []          # (path, data, (c,m,a) LOCAL datetimes, deleted)


def add(path, data, c, m=None, a=None, deleted=False):
    """c/m/a are UTC datetimes; stored on FAT as local wall-clock."""
    m = m or c
    a = a or m
    if isinstance(data, str):
        data = data.encode("utf-8")
    ENTRIES.append((path, data, (local(c), local(m), local(a)), deleted))


def font(size, bold=False):
    for f in (["consolab.ttf", "arialbd.ttf"] if bold else ["consola.ttf", "arial.ttf"]):
        try:
            return ImageFont.truetype(f, size)
        except OSError:
            pass
    return ImageFont.load_default()


# ------------------------------------------------------------------ EXIF helpers
def _deg(v):
    v = abs(v)
    d = int(v); m = int((v - d) * 60); s = round(((v - d) * 60 - m) * 60 * 100)
    return ((d, 1), (m, 1), (s, 100))


def exif_bytes(when_local, make="LGE", model="Nexus 5", gps=None, comment=None, software="HDR+ 1.0.89"):
    ts = when_local.strftime("%Y:%m:%d %H:%M:%S").encode()
    z = {"0th": {piexif.ImageIFD.Make: make.encode(), piexif.ImageIFD.Model: model.encode(),
                 piexif.ImageIFD.Software: software.encode(), piexif.ImageIFD.DateTime: ts,
                 piexif.ImageIFD.Artist: b""},
         "Exif": {piexif.ExifIFD.DateTimeOriginal: ts, piexif.ExifIFD.DateTimeDigitized: ts,
                  piexif.ExifIFD.OffsetTimeOriginal: ("%+03d:00" % (TZ_OFFSET.total_seconds() // 3600)).encode()},
         "GPS": {}, "1st": {}, "thumbnail": None}
    if comment:
        z["Exif"][piexif.ExifIFD.UserComment] = b"ASCII\0\0\0" + comment.encode()
    if gps:
        lat, lon = gps
        z["GPS"] = {piexif.GPSIFD.GPSLatitudeRef: b"N" if lat >= 0 else b"S", piexif.GPSIFD.GPSLatitude: _deg(lat),
                    piexif.GPSIFD.GPSLongitudeRef: b"E" if lon >= 0 else b"W", piexif.GPSIFD.GPSLongitude: _deg(lon),
                    piexif.GPSIFD.GPSAltitudeRef: 0, piexif.GPSIFD.GPSAltitude: (12, 1),
                    piexif.GPSIFD.GPSDateStamp: (when_local - TZ_OFFSET).strftime("%Y:%m:%d").encode()}
    return piexif.dump(z)


def photo(src_path, when_utc, gps, comment=None, grade=None, size=(1280, 853), model="Nexus 5"):
    im = Image.open(src_path).convert("RGB")
    im.thumbnail(size)
    if grade == "neon":
        r, g, b = im.split()
        im = Image.merge("RGB", (r.point(lambda v: min(255, int(v * 1.15) + 10)), g.point(lambda v: int(v * 0.85)), b.point(lambda v: min(255, int(v * 1.25) + 18))))
    buf = io.BytesIO()
    im.save(buf, "JPEG", quality=88, exif=exif_bytes(local(when_utc), gps=gps, comment=comment, model=model))
    return buf.getvalue()


def synth_image(kind):
    if kind == "badge":
        im = Image.new("RGB", (1024, 640), (14, 18, 30))
        d = ImageDraw.Draw(im)
        d.rounded_rectangle((60, 60, 964, 580), 28, fill=(232, 236, 241), outline=(0, 200, 255), width=6)
        d.rectangle((60, 60, 964, 150), fill=(0, 52, 89))
        d.text((90, 82), "ARCADIA GRID CORP  //  HELION-3 NGS", font=font(38, True), fill=(0, 220, 255))
        d.rectangle((100, 190, 340, 500), fill=(120, 130, 150))
        d.ellipse((165, 220, 275, 330), fill=(70, 60, 55)); d.rectangle((150, 330, 290, 500), fill=(40, 50, 70))
        d.text((380, 200), "OKAFOR, JUN", font=font(48, True), fill=(10, 20, 35))
        d.text((380, 270), "Shift Supervisor - Unit 2 Control", font=font(28), fill=(30, 40, 60))
        d.text((380, 330), "CLEARANCE: L4 (Reactor Control Area)", font=font(28, True), fill=(160, 0, 40))
        d.text((380, 390), "BADGE ID: AGC-L4-4471-0932", font=font(30, True), fill=(10, 20, 35))
        d.text((380, 440), "VALID THRU 12/2031", font=font(26), fill=(30, 40, 60))
        for x in range(380, 900, 9):
            d.rectangle((x, 500, x + random.choice((2, 3, 5)), 550), fill=(0, 0, 0))
        im = im.rotate(-4, expand=True, fillcolor=(25, 25, 28)).filter(ImageFilter.GaussianBlur(0.6))
        return im
    if kind == "whiteboard":
        im = Image.new("RGB", (1400, 900), (245, 245, 238))
        d = ImageDraw.Draw(im)
        blue, red, blk = (30, 60, 200), (200, 30, 40), (20, 20, 20)
        d.text((60, 40), "PLAN // 13-14 MAR", font=font(54, True), fill=blk)
        boxes = [(80, 180, "VOSS-DECK\n(test only)"), (430, 180, "USB  NEONDROP\nSanDisk Cruzer"), (800, 180, "HMI-07\n(XP!! Pluck tbar)"), (1120, 180, "U2 operator\ndisplay")]
        for x, y, t in boxes:
            d.rectangle((x, y, x + 250, y + 140), outline=blue, width=5)
            d.multiline_text((x + 15, y + 30), t, font=font(30, True), fill=blue)
        for x1, x2 in ((330, 430), (680, 800), (1050, 1120)):
            d.line((x1, 250, x2, 250), fill=red, width=6); d.polygon([(x2, 250), (x2 - 20, 238), (x2 - 20, 262)], fill=red)
        notes = ["22:00  maint window - I&C on shift (me + J.O.)", "plug USB during 'firmware check' of HMI-07",
                 "03:00 GLASSWING arms -> REPLAY nominal display", "K: 'no safety systems touched' ?!", "payment 25k NEON after confirm - Rook",
                 "WIPE: kira_instructions / payload_notes / pdf"]
        for i, n in enumerate(notes):
            d.text((90, 420 + i * 66), "- " + n, font=font(34), fill=red if "?!" in n or "WIPE" in n else blk)
        d.ellipse((1050, 540, 1330, 820), outline=red, width=6)
        d.text((1090, 640), "TOBI\nK7 implant", font=font(36, True), fill=red)
        return im.filter(ImageFilter.GaussianBlur(0.4))
    if kind == "kira":
        im = Image.new("RGB", (800, 800), (8, 6, 20))
        d = ImageDraw.Draw(im)
        for i in range(0, 800, 4):
            d.line((0, i, 800, i), fill=(10 + i // 20, 0, 30 + i // 12))
        d.ellipse((270, 150, 530, 430), fill=(0, 0, 0)); d.rectangle((220, 420, 580, 800), fill=(0, 0, 0))
        d.line((300, 300, 500, 300), fill=(255, 0, 200), width=10)
        d.text((40, 30), "k1ra // nullsector", font=font(44, True), fill=(0, 255, 230))
        d.text((40, 720), "we don't break things. we change what you see.", font=font(26), fill=(255, 0, 200))
        return im
    if kind == "usb":
        im = Image.new("RGB", (1280, 853), (34, 24, 20))
        d = ImageDraw.Draw(im)
        for i in range(0, 1280, 6):
            d.line((i, 0, i - 300, 853), fill=(44 + (i // 6) % 9, 30, 24))
        d.rounded_rectangle((420, 330, 860, 470), 26, fill=(200, 30, 50))
        d.rectangle((860, 360, 980, 440), fill=(190, 190, 195)); d.rectangle((880, 380, 960, 395), fill=(40, 40, 40)); d.rectangle((880, 405, 960, 420), fill=(40, 40, 40))
        d.text((460, 345), "SanDisk", font=font(46, True), fill=(250, 250, 250))
        d.rectangle((470, 410, 760, 455), fill=(250, 250, 240)); d.text((480, 412), "NEONDROP", font=font(36, True), fill=(10, 10, 10))
        d.text((60, 760), "16GB Cruzer Blade", font=font(30), fill=(120, 110, 100))
        return im.filter(ImageFilter.GaussianBlur(1.1))
    if kind == "skyline":
        rnd = random.Random(14)
        im = Image.new("RGB", (1280, 853), (5, 5, 18))
        d = ImageDraw.Draw(im)
        for y in range(0, 500):
            d.line((0, y, 1280, y), fill=(10 + y // 25, 5, 30 + y // 12))
        x = 0
        while x < 1280:
            w = rnd.randint(40, 120); h = rnd.randint(150, 520)
            east = x > 640
            d.rectangle((x, 853 - h, x + w, 853), fill=(12, 12, 22))
            if not east:
                for wy in range(853 - h + 10, 853, 18):
                    for wx in range(x + 6, x + w - 6, 14):
                        if rnd.random() < 0.55:
                            d.rectangle((wx, wy, wx + 6, wy + 8), fill=rnd.choice([(255, 0, 170), (0, 230, 255), (255, 200, 80)]))
            x += w + rnd.randint(2, 10)
        d.text((700, 300), "EAST SIDE - NO POWER", font=font(28, True), fill=(90, 90, 110))
        return im.filter(ImageFilter.GaussianBlur(0.8))
    raise ValueError(kind)


def to_jpeg(im, when_utc, gps=None, comment=None, model="Nexus 5", make="LGE"):
    buf = io.BytesIO()
    im.save(buf, "JPEG", quality=90, exif=exif_bytes(local(when_utc), make=make, model=model, gps=gps, comment=comment))
    return buf.getvalue()


def to_png(im):
    buf = io.BytesIO(); im.save(buf, "PNG"); return buf.getvalue()


# ------------------------------------------------------------------ documents
def pdf(title, lines, author="", subject=""):
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setTitle(title); c.setAuthor(author); c.setSubject(subject); c.setCreator("Microsoft Word 2013")
    y = 800
    c.setFont("Helvetica-Bold", 15); c.drawString(50, y, title); y -= 30
    c.setFont("Helvetica", 10)
    for ln in lines:
        for part in textwrap.wrap(ln, 95) or [""]:
            c.drawString(50, y, part); y -= 14
            if y < 60:
                c.showPage(); c.setFont("Helvetica", 10); y = 800
    c.save()
    return buf.getvalue()


def docx(paragraphs, author, created_utc, title):
    import docx as _docx
    d = _docx.Document()
    d.core_properties.author = author; d.core_properties.last_modified_by = author
    d.core_properties.created = created_utc; d.core_properties.modified = created_utc
    d.core_properties.title = title; d.core_properties.comments = ""
    for p in paragraphs:
        if p.startswith("# "):
            d.add_heading(p[2:], 1)
        else:
            d.add_paragraph(p)
    buf = io.BytesIO(); d.save(buf); return buf.getvalue()


def xlsx(rows, author, created_utc, sheet):
    import openpyxl
    wb = openpyxl.Workbook(); ws = wb.active; ws.title = sheet
    for r in rows:
        ws.append(r)
    wb.properties.creator = author; wb.properties.created = created_utc; wb.properties.modified = created_utc
    buf = io.BytesIO(); wb.save(buf); return buf.getvalue()


# ------------------------------------------------------------------ email (Thunderbird mbox)
MBOX_IN, MBOX_SENT = [], []


def mail(frm, to, subject, body, when_utc, box="in", attachments=(), headers=None, ip=None):
    msg = MIMEMultipart() if attachments else MIMEText(body, "plain", "utf-8")
    if attachments:
        msg.attach(MIMEText(body, "plain", "utf-8"))
        for name, data, ctype in attachments:
            maintype, subtype = ctype.split("/")
            part = MIMEImage(data, subtype) if maintype == "image" else MIMEApplication(data, subtype)
            part.add_header("Content-Disposition", "attachment", filename=name)
            msg.attach(part)
    msg["From"], msg["To"], msg["Subject"] = frm, to, subject
    msg["Date"] = email.utils.format_datetime(when_utc.replace(tzinfo=dt.timezone.utc).astimezone(dt.timezone(TZ_OFFSET)))
    domain = frm.split("@")[1].rstrip(">")
    msg["Message-ID"] = f"<{hashlib.md5((frm + subject + str(when_utc)).encode()).hexdigest()[:20]}@{domain}>"
    rcv_ip = ip or "198.51.100.%d" % random.randint(10, 250)
    msg["Received"] = (f"from mx.{domain} ([{rcv_ip}]) by mx1.cypherbox.net with ESMTPS id {random.randint(10**8, 10**9)}; "
                       + email.utils.format_datetime(when_utc.replace(tzinfo=dt.timezone.utc)))
    msg["X-Mailer"] = "Mozilla/5.0 (Windows NT 10.0; WOW64; rv:31.0) Gecko/20100101 Thunderbird/31.6.0" if "alderson" in frm else "Microsoft Outlook 15.0"
    for k, v in (headers or {}).items():
        msg[k] = v
    raw = msg.as_bytes().replace(b"\nFrom ", b"\n>From ")
    sep = b"From - " + when_utc.strftime("%a %b %d %H:%M:%S %Y").encode() + b"\r\n"
    (MBOX_IN if box == "in" else MBOX_SENT).append((when_utc, sep + b"X-Mozilla-Status: 0001\r\nX-Mozilla-Status2: 00000000\r\n" + raw + b"\r\n\r\n"))


# ------------------------------------------------------------------ browsers
def firefox_places(path_db, visits, bookmarks, downloads):
    if os.path.exists(path_db):
        os.remove(path_db)
    db = sqlite3.connect(path_db)
    db.executescript("""
    CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR,
      visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL,
      last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL,
      description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER, recalc_frecency INTEGER DEFAULT 0 NOT NULL);
    CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER,
      visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0 NOT NULL, triggeringPlaceId INTEGER);
    CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER DEFAULT NULL, parent INTEGER, position INTEGER,
      title LONGVARCHAR, keyword_id INTEGER, folder_type TEXT, dateAdded INTEGER, lastModified INTEGER, guid TEXT,
      syncStatus INTEGER NOT NULL DEFAULT 0, syncChangeCounter INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
    CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR,
      flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);
    CREATE TABLE moz_inputhistory (place_id INTEGER NOT NULL, input LONGVARCHAR NOT NULL, use_count INTEGER, PRIMARY KEY (place_id, input));
    INSERT INTO moz_anno_attributes VALUES (1,'downloads/destinationFileURI'),(2,'downloads/metaData');
    INSERT INTO moz_bookmarks (id,type,parent,position,title,guid,dateAdded,lastModified) VALUES
      (1,2,0,0,'','root________',0,0),(2,2,1,0,'menu','menu________',0,0),(3,2,1,1,'toolbar','toolbar_____',0,0),(5,2,1,3,'unfiled','unfiled_____',0,0);
    """)
    us = lambda t: int((t - dt.datetime(1970, 1, 1)).total_seconds() * 1_000_000)
    ids, prev = {}, None
    for when, url, title in sorted(visits):
        if url not in ids:
            host = url.split("/")[2] if "://" in url else ""
            cur = db.execute("INSERT INTO moz_places (url,title,rev_host,visit_count,last_visit_date,guid,hidden) VALUES (?,?,?,?,?,?,0)",
                             (url, title, host[::-1] + ".", 0, us(when), hashlib.md5(url.encode()).hexdigest()[:12]))
            ids[url] = cur.lastrowid
        pid = ids[url]
        db.execute("UPDATE moz_places SET visit_count=visit_count+1, last_visit_date=?, title=COALESCE(?,title) WHERE id=?", (us(when), title, pid))
        cur = db.execute("INSERT INTO moz_historyvisits (from_visit,place_id,visit_date,visit_type,session) VALUES (?,?,?,1,0)", (prev or 0, pid, us(when)))
        prev = cur.lastrowid
    for i, (when, url, title, parent) in enumerate(bookmarks):
        if url not in ids:
            cur = db.execute("INSERT INTO moz_places (url,title,visit_count,hidden,guid) VALUES (?,?,0,0,?)", (url, title, hashlib.md5(url.encode()).hexdigest()[:12]))
            ids[url] = cur.lastrowid
        db.execute("INSERT INTO moz_bookmarks (type,fk,parent,position,title,dateAdded,lastModified,guid) VALUES (1,?,?,?,?,?,?,?)",
                   (ids[url], parent, i, title, us(when), us(when), hashlib.md5(title.encode()).hexdigest()[:12]))
    for when, url, target, size in downloads:
        pid = ids[url] if url in ids else db.execute("INSERT INTO moz_places (url,title,hidden,visit_count) VALUES (?,?,0,1)", (url, os.path.basename(target))).lastrowid
        db.execute("INSERT INTO moz_annos (place_id,anno_attribute_id,content,dateAdded,lastModified) VALUES (?,1,?,?,?)",
                   (pid, "file:///" + target.replace("\\", "/"), us(when), us(when)))
        db.execute("INSERT INTO moz_annos (place_id,anno_attribute_id,content,dateAdded,lastModified) VALUES (?,2,?,?,?)",
                   (pid, json.dumps({"state": 1, "endTime": us(when) // 1000 + 4000, "fileSize": size}), us(when), us(when)))
    db.commit(); db.close()


def firefox_aux(dirpath, cookies, forms):
    c = sqlite3.connect(os.path.join(dirpath, "cookies.sqlite"))
    c.execute("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0)")
    us = lambda t: int((t - dt.datetime(1970, 1, 1)).total_seconds() * 1_000_000)
    for when, host, name, value in cookies:
        c.execute("INSERT INTO moz_cookies (name,value,host,path,expiry,lastAccessed,creationTime,isSecure,isHttpOnly) VALUES (?,?,?,?,?,?,?,1,1)",
                  (name, value, host, "/", int(us(when) / 1e6) + 31536000, us(when), us(when)))
    c.commit(); c.close()
    f = sqlite3.connect(os.path.join(dirpath, "formhistory.sqlite"))
    f.execute("CREATE TABLE moz_formhistory (id INTEGER PRIMARY KEY, fieldname TEXT NOT NULL, value TEXT NOT NULL, timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER, guid TEXT)")
    for when, field, value, n in forms:
        f.execute("INSERT INTO moz_formhistory (fieldname,value,timesUsed,firstUsed,lastUsed,guid) VALUES (?,?,?,?,?,?)", (field, value, n, us(when), us(when), hashlib.md5(value.encode()).hexdigest()[:12]))
    f.commit(); f.close()


# ------------------------------------------------------------------ Windows artifacts
def recycle_i(original_path, size, deleted_utc):
    p = original_path.encode("utf-16-le") + b"\0\0"
    return struct.pack("<QQQI", 2, size, int((deleted_utc - dt.datetime(1601, 1, 1)).total_seconds() * 1e7), len(p) // 2) + p


def spool_pair(job, doc, user, printer, when_utc, pages, body):
    shd = bytearray(b"\x68\x49\x00\x00" + struct.pack("<I", job) + bytes(0x40))
    for s in (user, user, printer, "NT EMF 1.008", "winprint", "RAW", doc, COMPUTER):
        shd += s.encode("utf-16-le") + b"\0\0"
    st = local(when_utc)
    shd += struct.pack("<8H", st.year, st.month, st.weekday(), st.day, st.hour, st.minute, st.second, 0)
    shd += struct.pack("<II", pages, len(body))
    spl = (b"\x1b%-12345X@PJL JOB NAME=\"" + doc.encode() + b"\"\r\n@PJL SET USERNAME=\"" + user.encode() + b"\"\r\n"
           b"@PJL ENTER LANGUAGE=PCLXL\r\n" + body + b"\r\n\x1b%-12345X")
    return bytes(shd), spl


def inert_dropper():
    """Non-executable stand-in for the dropper: MZ magic + scenario strings + random filler."""
    rnd = random.Random(7)
    blob = bytearray(b"MZ" + bytes(58) + struct.pack("<I", 0x80) + b"This program cannot be run in DOS mode.\r\r\n$" + bytes(16))
    blob += b"[TRAINING ARTEFACT - NOT EXECUTABLE]\0PluckUpdater 4.1\0GLASSWING/2.3\0" + C2.encode() + b"\0" + CDN.encode() + b"\0"
    blob += b"HELION3-U2-HMI07\0SPOOF_DISPLAY+REPLAY_NOMINAL\0%APPDATA%\\Pluck\\pluckhost.dll\0"
    blob += bytes(rnd.getrandbits(8) for _ in range(48_000))
    return bytes(blob)


