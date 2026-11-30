"""Run the CLI analysis steps against the evidence and render their real output as console-style screenshots."""
import base64, codecs, datetime as dt, os, sqlite3, struct, subprocess, sys, tempfile
import pytsk3
from PIL import Image, ImageDraw, ImageFont
from regipy.registry import RegistryHive

IMG, OUT = sys.argv[1], sys.argv[2]
SEVENZIP = r"C:\Program Files\7-Zip\7z.exe"
work = tempfile.mkdtemp()
fs = pytsk3.FS_Info(pytsk3.Img_Info(IMG), offset=2048 * 512)


def export(path):
    f = fs.open(path)
    dst = os.path.join(work, os.path.basename(path))
    open(dst, "wb").write(f.read_random(0, f.info.meta.size))
    return dst


def render(name, title, lines):
    fnt = ImageFont.truetype("consola.ttf", 17)
    w = max(80, max(len(l) for l in lines) + 2) * 10
    h = 40 + 22 * (len(lines) + 1)
    im = Image.new("RGB", (w, h), (12, 12, 12))
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, w, 28), fill=(40, 40, 40))
    d.text((10, 5), title, font=fnt, fill=(220, 220, 220))
    for i, l in enumerate(lines):
        col = (90, 220, 120) if l.startswith(("PS>", "$ ")) else (215, 215, 215)
        d.text((10, 38 + i * 22), l, font=fnt, fill=col)
    im.save(os.path.join(OUT, name))
    print("saved", name)


FT = lambda v: dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=v // 10)
H = "/Users/elliot"

# T01 hidden temp file -> Base64
tmp = export(f"{H}/AppData/Local/Temp/~s3p10l.tmp")
raw = open(tmp, "rb").read()
dec = base64.b64decode(raw).decode()
render("T01_base64_decode_hidden_note.png", "PowerShell - decode hidden ~s3p10l.tmp",
       ["PS> Get-Content .\\~s3p10l.tmp", raw.decode()[:96] + "...", "",
        "PS> [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((Get-Content .\\~s3p10l.tmp)))"] + dec.splitlines())

# T02 encrypted archive
arc = export(f"{H}/Documents/backup/keys.7z")
bad = subprocess.run([SEVENZIP, "l", "-pguess", arc], capture_output=True, text=True)
good = subprocess.run([SEVENZIP, "x", "-y", f"-o{work}\\keys", "-pWonderWheel1920", arc], capture_output=True, text=True)
body = open(os.path.join(work, "keys", "five_nine.txt")).read().splitlines()
wr = open(os.path.join(work, "keys", "wr_contact.txt")).read().splitlines()
render("T02_7zip_decrypt_keys.png", "7-Zip - keys.7z (AES-256, encrypted headers)",
       ["PS> 7z l -pguess keys.7z"] + [l for l in (bad.stdout + bad.stderr).splitlines() if "ERROR" in l or "Wrong" in l][:2] + [
        "", "PS> 7z x -pWonderWheel1920 keys.7z"] + [l for l in good.stdout.splitlines() if l.startswith(("Everything", "Files", "Size"))] + [
        "", "PS> Get-Content .\\keys\\five_nine.txt"] + body + ["", "PS> Get-Content .\\keys\\wr_contact.txt"] + wr)

# T03 UserAssist (ROT13)
nt = RegistryHive(export(f"{H}/NTUSER.DAT"))
k = nt.get_key("\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count")
rows = []
for v in k.iter_values(as_json=True):
    data = bytes.fromhex(v.value) if isinstance(v.value, str) else v.value
    cnt = struct.unpack_from("<I", data, 4)[0]
    last = FT(struct.unpack_from("<Q", data, 60)[0])
    rows.append((last, f"{last:%Y-%m-%d %H:%M:%S} UTC  runs={cnt:<3} {codecs.decode(v.name, 'rot13')}", v.name))
rows.sort()
render("T03_regipy_userassist_rot13.png", "regipy - NTUSER.DAT UserAssist {CEBFF5CD...} (ROT13 decoded)",
       ["$ python userassist.py NTUSER.DAT", "raw value name example: " + [r[2] for r in rows if "shkfbpl" in r[2]][0], ""] + [r[1] for r in rows])

# T04 Wi-Fi network profiles
sw = RegistryHive(export("/Windows/System32/config/SOFTWARE"))
lines = ["$ python networklist.py SOFTWARE", f"{'ProfileName':<24}{'DateCreated (local)':<22}DateLastConnected (local)"]
for sk in sw.get_key("\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles").iter_subkeys():
    vals = {v.name: v.value for v in sk.iter_values()}
    st = lambda b: "%04d-%02d-%02d %02d:%02d:%02d" % tuple(struct.unpack("<8H", bytes.fromhex(b) if isinstance(b, str) else b)[i] for i in (0, 1, 3, 4, 5, 6))
    lines.append(f"{vals['ProfileName']:<24}{st(vals['DateCreated']):<22}{st(vals['DateLastConnected'])}")
render("T04_regipy_wifi_profiles.png", "regipy - SOFTWARE NetworkList\\Profiles", lines)

# T05 USBSTOR timestamps
sy = RegistryHive(export("/Windows/System32/config/SYSTEM"))
lines = ["$ python usbstor.py SYSTEM", "0064=first install  0066=last arrival  0067=last removal (UTC)", ""]
for dev in sy.get_key("\\ControlSet001\\Enum\\USBSTOR").iter_subkeys():
    for inst in dev.iter_subkeys():
        fn = [v.value for v in inst.iter_values() if v.name == "FriendlyName"][0]
        lines.append(f"{fn}   serial={inst.name[:-2]}")
        props = inst.get_subkey("Properties").get_subkey("{83da6326-97a6-4088-9453-a1923f573b29}")
        for code in ("0064", "0066", "0067"):
            try:
                v = list(props.get_subkey(code).iter_values())[0].value
                lines.append(f"   {code}: {v:%Y-%m-%d %H:%M:%S} UTC")
            except Exception:
                pass
lines += ["", "NTUSER MountPoints2 labels:"]
for sk in nt.get_key("\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2").iter_subkeys():
    lines.append(f"   {sk.name}  _LabelFromReg={[v.value for v in sk.iter_values()][0]}")
render("T05_regipy_usbstor_times.png", "regipy - SYSTEM USBSTOR device properties", lines)

# T06 Tor Browser history
db = sqlite3.connect(export(f"{H}/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/places.sqlite"))
q = "SELECT datetime(v.visit_date/1000000,'unixepoch'), p.url, p.title FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id ORDER BY v.visit_date"
render("T06_sqlite_tor_history.png", "DB Browser / sqlite3 - Tor Browser places.sqlite",
       ["sqlite> " + q, ""] + [f"{a} | {b} | {c}" for a, b, c in db.execute(q)])

# T07 SYSTEM / SOFTWARE basics
CS = "\\ControlSet001"
v = lambda hv, k: {x.name: x.value for x in hv.get_key(k).iter_values()}
tz = v(sy, CS + "\\Control\\TimeZoneInformation")
sd = v(sy, CS + "\\Control\\Windows")["ShutdownTime"]
sd = bytes.fromhex(sd) if isinstance(sd, str) else sd
nic = v(sy, CS + "\\Services\\Tcpip\\Parameters\\Interfaces\\{c0ffee09-5a1e-4b2e-9f31-0c0de15f0c1e}")
cv = v(sw, "\\Microsoft\\Windows NT\\CurrentVersion")
lines = ["$ python sysinfo.py SYSTEM SOFTWARE",
         f"ComputerName          : {v(sy, CS + chr(92) + 'Control' + chr(92) + 'ComputerName' + chr(92) + 'ComputerName')['ComputerName']}",
         f"ProductName           : {cv['ProductName']} (build {cv['CurrentBuild']})",
         f"RegisteredOwner / Org : {cv['RegisteredOwner']} / {cv['RegisteredOrganization']}",
         f"InstallDate (epoch)   : {cv['InstallDate']} -> {dt.datetime.utcfromtimestamp(cv['InstallDate']):%Y-%m-%d %H:%M:%S} UTC",
         f"TimeZoneKeyName       : {tz['TimeZoneKeyName']}   Bias={tz['Bias']} min  ActiveTimeBias={tz['ActiveTimeBias']} min",
         f"ShutdownTime          : {FT(struct.unpack('<Q', sd[:8])[0]):%Y-%m-%d %H:%M:%S} UTC",
         f"DhcpIPAddress         : {nic['DhcpIPAddress']}   DhcpServer={nic['DhcpServer']}   DhcpDomain={nic['DhcpDomain']}"]
render("T07_regipy_system_info.png", "regipy - SYSTEM / SOFTWARE basics", lines)
