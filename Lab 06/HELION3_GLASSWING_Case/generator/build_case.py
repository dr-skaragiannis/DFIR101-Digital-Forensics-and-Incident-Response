"""Assemble the VOSS-DECK evidence image (FAT32 in MBR) from scenario content."""
import base64, datetime, os, sqlite3, struct, sys, tempfile, zipfile, io, json, hashlib
from gen_content import *
from fat32 import Fat32Image

BUILD = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.join(BUILD, "img_src")
OUT = sys.argv[1]
H = HOME
FF = f"{H}/AppData/Roaming/Mozilla/Firefox/Profiles/k7v2neon.default-release"
TOR = f"{H}/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default"
TB = f"{H}/AppData/Roaming/Thunderbird/Profiles/q3m8lumen.default-release/Mail/mail.lumen.cyb"
T0 = L(2030, 11, 2, 14, 7)


def src(name):
    p = os.path.join(IMG, name)
    return p if os.path.exists(p) else None


# ================================================================== system files
def hive_bytes(name, internal):
    """Load a built hive and rewrite the regf header file-name field (0x30, 64 bytes UTF-16) + checksum (0x1FC)."""
    b = bytearray(open(os.path.join(BUILD, "hives", name), "rb").read())
    b[0x30:0x70] = internal[-31:].encode("utf-16-le").ljust(64, b"\0")
    x = 0
    for i in range(0, 0x1FC, 4):
        x ^= struct.unpack_from("<I", b, i)[0]
    struct.pack_into("<I", b, 0x1FC, x)
    return bytes(b)


for hv in ("SYSTEM", "SOFTWARE"):
    add(f"Windows/System32/config/{hv}", hive_bytes(hv, f"\\SystemRoot\\System32\\Config\\{hv}"), T0, L(2031, 3, 15, 0, 12, 44))
add(f"{H}/NTUSER.DAT", hive_bytes("NTUSER.DAT", f"\\??\\C:\\Users\\{USER}\\ntuser.dat"), L(2030, 11, 2, 14, 20), L(2031, 3, 15, 0, 12, 40))
add("Windows/System32/drivers/etc/hosts",
    "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# localhost name resolution is handled within DNS itself.\r\n"
    "#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n\r\n"
    "# --- lab redirect for pluck test (K said do NOT leave this) ---\r\n10.66.6.6\tupdate.pluck-cdn.cyb\r\n10.66.6.6\trelay.nullsector.cyb\r\n",
    T0, L(2031, 3, 12, 21, 52, 10))
setupapi = f"""[Device Install Log]
     OS Version = 10.0.19045
     Service Pack = 0.0
     Suite = 0x0100
     ProductType = 1
     Architecture = amd64

>>>  [Device Install (Hardware initiated) - USB\\VID_0951&PID_1666\\{KINGSTON_SN}]
>>>  Section start 2031/01/09 08:02:11.204
     ump: Creating Install Process: DrvInst.exe 08:02:11.211
<<<  Section end 2031/01/09 08:02:14.903
<<<  [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_Kingston&Prod_DataTraveler_3.0&Rev_PMAP\\{KINGSTON_SN}&0]
>>>  Section start 2031/01/09 08:02:15.118
<<<  Section end 2031/01/09 08:02:17.552
<<<  [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USB\\VID_04E8&PID_6860\\{SAMSUNG_SN}]
>>>  Section start 2031/03/08 23:49:58.031
     dvi: Device Description: Kurogane Kphone 9
<<<  Section end 2031/03/08 23:50:02.640
<<<  [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USB\\VID_0781&PID_5567\\{SANDISK_SN}]
>>>  Section start 2031/03/12 21:47:01.876
     ump: Creating Install Process: DrvInst.exe 21:47:01.880
<<<  Section end 2031/03/12 21:47:02.990
<<<  [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\\{SANDISK_SN}&0]
>>>  Section start 2031/03/12 21:47:03.512
     dvi: Device Description: SanDisk Cruzer Blade USB Device
     dvi: Volume label: NEONDROP
<<<  Section end 2031/03/12 21:47:05.018
<<<  [Exit status: SUCCESS]
"""
add("Windows/INF/setupapi.dev.log", setupapi.replace("\n", "\r\n"), T0, L(2031, 3, 12, 21, 47, 5))

shd, spl = spool_pair(12, "Helion3_U2_RCS_PumpSetpoints.pdf", USER, "HP LaserJet Pro M404dn (Home)", L(2031, 3, 10, 18, 21, 40), 4,
                      b"ARCADIA GRID CORP - HELION-3 NGS - UNIT 2\r\nRCS PUMP B/C SETPOINT TABLE rev 14 (CONTROLLED - L4)\r\n"
                      b"Source: \\\\10.20.3.15\\hmi_share\\Unit2\\setpoints\\RCS_pumps_rev14.pdf\r\nHMI-07 display group: U2-RCS-OVW\r\n"
                      b"[watermark] Printed by mvoss on VOSS-DECK 2031-03-10 18:21\r\n")
add("Windows/System32/spool/PRINTERS/00012.SHD", shd, L(2031, 3, 10, 18, 21, 40))
add("Windows/System32/spool/PRINTERS/00012.SPL", spl, L(2031, 3, 10, 18, 21, 40))
wlan = lambda ssid, auth: f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
\t<name>{ssid}</name>
\t<SSIDConfig><SSID><name>{ssid}</name></SSID></SSIDConfig>
\t<connectionType>ESS</connectionType><connectionMode>{'manual' if 'k1ra' in ssid else 'auto'}</connectionMode>
\t<MSM><security><authEncryption><authentication>{auth}</authentication><encryption>AES</encryption></authEncryption></security></MSM>
</WLANProfile>
"""
for i, (ssid, auth, when) in enumerate([("VossHome_5G", "WPA3SAE", L(2030, 11, 2, 14, 25)), ("ARCADIA-CORP", "WPA2", L(2030, 11, 9, 7, 50)),
                                        ("RamenNebula_Guest", "open", L(2031, 3, 8, 20, 52, 40)), ("k1ra_hotspot", "WPA2PSK", L(2031, 3, 8, 21, 31, 5))]):
    add(f"ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{{4B8E7D21-5C3A-4F0E-9A61-2D7C88E1F0A3}}/{{{i:08X}-71C0-4A8C-AF55-0D7F6A21C00{i}}}.xml",
        wlan(ssid, auth), when)

# ================================================================== Recycle Bin
RB = f"$Recycle.Bin/{SID}"
kira_instr = """K // instructions (burn after reading)
1. pull pluck_update_2031.zip from the drop. hash must match 5e1f...c0de. do NOT run it on your own deck.
2. copy ONLY the exe to the NEONDROP stick. nothing else on the stick.
3. maint window 13 Mar 22:00. HMI-07 still runs the old Pluck toolbar - it auto-runs the updater from removable media.
4. you do NOT touch safety systems. GLASSWING only freezes the operator display (replay). the plant trips itself. nobody gets hurt.
5. after: wipe this, wipe your notes, CCleaner. Rook pays 25k NEON on confirm.
6. if Halden asks: you were checking HMI-07 firmware like the work order says.
-- k
"""
add(f"{RB}/desktop.ini", "[.ShellClassInfo]\r\nCLSID={645FF040-5081-101B-9F08-00AA002F954E}\r\n", L(2030, 11, 2, 14, 21))
add(f"{RB}/$IK7Q2XA.txt", recycle_i(f"C:\\Users\\{USER}\\Desktop\\kira_instructions.txt", len(kira_instr), L(2031, 3, 14, 10, 15, 31)), L(2031, 3, 14, 10, 15, 31))
add(f"{RB}/$RK7Q2XA.txt", kira_instr.replace("\n", "\r\n"), L(2031, 2, 28, 23, 10, 2), L(2031, 3, 12, 21, 31, 40))
wb_png = to_png(synth_image("whiteboard"))
add(f"{RB}/$IW8BRD1.png", recycle_i(f"C:\\Users\\{USER}\\Pictures\\whiteboard_plan.png", len(wb_png), L(2031, 3, 14, 10, 16, 2)), L(2031, 3, 14, 10, 16, 2))
add(f"{RB}/$RW8BRD1.png", wb_png, L(2031, 3, 9, 0, 41, 10))

# ================================================================== Documents
docs = f"{H}/Documents"
add(f"{docs}/Helion3_U2_IC_Notes.docx", docx([
    "# Helion-3 Unit 2 - I&C engineering notes (M. Voss)",
    "HMI-07 (U2 operator overview) is still the legacy Windows XP SP2 box. Vendor says replacement Q3/2031.",
    "HMI-07 has the old 'Pluck' toolbar from the 2005 vendor image. Pluck updater checks removable media (E:) at insert. Raised CR-2031-044 to remove it - rejected (no budget).",
    "Maintenance window U2: 2031-03-13 22:00 - 2031-03-14 02:00. I&C on shift: M. Voss, J. Okafor (supervisor).",
    "Jump host HELION-JMP-02 = 10.20.3.15. Share \\\\10.20.3.15\\hmi_share holds setpoint tables (L4).",
    "HMI-07 CMOS battery dead - clock resets to 2005. Ticket open since Jan.",
    "Reminder: badge release printing only for L4 docs (SecurePrint Bldg C)."], FULLNAME, L(2031, 2, 18, 20, 5), "U2 I&C notes"),
    L(2031, 2, 18, 20, 5), L(2031, 3, 2, 19, 44))
add(f"{docs}/Arcadia_ShiftRoster_Mar2031.xlsx", xlsx([
    ["Date", "Shift", "Supervisor", "I&C on call", "Notes"],
    ["2031-03-11", "Night", "J. Okafor", "R. Brandt", ""], ["2031-03-12", "Night", "J. Okafor", "R. Brandt", ""],
    ["2031-03-13", "Night + MAINT U2", "J. Okafor", "M. Voss", "HMI-07 firmware check WO-7781"],
    ["2031-03-14", "Night", "L. Petrov", "M. Voss", ""], ["2031-03-15", "Night", "L. Petrov", "R. Brandt", ""]],
    "Arcadia HR Scheduling", L(2031, 2, 27, 9), "March"), L(2031, 2, 27, 18, 2), L(2031, 2, 27, 18, 2))
invoice = pdf("Synapse Health Clinic - Invoice SH-2031-0217", [
    "Patient: Tobias Voss    Guarantor: Mara Voss", "Procedure: Kurogane Synapse K7 neural implant (replacement of failing K4 lattice)",
    "Amount due: 148,000 CR    Due date: 2031-03-31", "Payment accepted in CR bank transfer or NEON (wallet nx1qsynapse0clinic4k7)",
    "Failure to pay will result in suspension of firmware updates for the existing K4 implant.",
    "Dr. Lena Ishikawa, Chief of Neuroprosthetics"], "Synapse Health Clinic", "invoice")
add(f"{docs}/Synapse_Invoice_SH-2031-0217.pdf", invoice, L(2031, 2, 3, 10, 12), L(2031, 2, 3, 10, 12))
add(f"{docs}/letter_to_tobias.txt",
    "Tobi,\r\n\r\nthe clinic will get paid. don't ask me how. I did something tonight that I can't undo.\r\n"
    "K swore nobody would get hurt and the plant just tripped like it should. I keep watching the news for the east grid.\r\n"
    "if anyone comes asking, you know nothing. I love you. play the synth when it gets too quiet.\r\n\r\n- M\r\n",
    L(2031, 3, 14, 23, 50, 12))
add(f"{docs}/Music/ramen_nebula_set.txt", "synthwave set list - Ramen Nebula open mic 08/03\r\n1. Neon Rain (orig)\r\n2. Chrome Lungs\r\n3. Tobi's Lullaby\r\n4. Coolant (feat. k)\r\n",
    L(2031, 3, 7, 22, 10))
receipt = pdf("NeonSync - Incoming transfer receipt", [
    f"Wallet: {WALLET_MARA}", f"From: {WALLET_ROOK}", "Amount: 5,000 NEON (advance)", "Time: 2031-03-01 11:58:40 UTC", "Memo: 'for the gear - R'",
    "TXID: 7e1c9a0f4b2d86e3c5a91f00d2b7e4c6a8f0d1e3b5c7a9e2f4d6b8a0c2e4f6a8"], "NeonSync", "receipt")
add(f"{H}/Pictures/ramen_menu.jpg", receipt, L(2031, 3, 1, 12, 5), L(2031, 3, 1, 12, 5))   # extension mismatch: PDF named .jpg

# ================================================================== Pictures (EXIF + GPS)
pics = f"{H}/Pictures/Camera Roll"
shots = [
    ("plant_exterior.jpg", "IMG_20310225_174012.jpg", L(2031, 2, 25, 17, 40, 12), GPS_PLANT, None),
    ("turbine_hall.jpg", "IMG_20310303_062201.jpg", L(2031, 3, 3, 6, 22, 1), GPS_PLANT, None),
    ("control_room.jpg", "IMG_20310303_062744.jpg", L(2031, 3, 3, 6, 27, 44), GPS_PLANT, "U2 overview - HMI-07 is the 3rd screen"),
    ("neon_street.jpg", "IMG_20310308_210455.jpg", L(2031, 3, 8, 21, 4, 55), GPS_RAMEN, "Ramen Nebula. K said look for the pink visor."),
    ("night_skyline.jpg", "IMG_20310314_034702.jpg", L(2031, 3, 14, 3, 47, 2), GPS_HOME, "east side dark"),
    ("usb_drive.jpg", "IMG_20310312_214001.jpg", L(2031, 3, 12, 21, 40, 1), GPS_HOME, "NEONDROP"),
    ("server_room.jpg", "IMG_20310220_131512.jpg", L(2031, 2, 20, 13, 15, 12), GPS_PLANT, None),
]
for srcname, dst, when, gps, comment in shots:
    s = src(srcname)
    if s:
        add(f"{pics}/{dst}", photo(s, when, gps, comment, grade="neon" if "neon" in srcname else None), when, when)
    elif srcname in ("usb_drive.jpg", "night_skyline.jpg"):
        add(f"{pics}/{dst}", to_jpeg(synth_image("usb" if "usb" in srcname else "skyline"), when, gps, comment), when, when)
add(f"{pics}/IMG_20310226_081433.jpg", to_jpeg(synth_image("badge"), L(2031, 2, 26, 8, 14, 33), GPS_PLANT, "J.O. badge - for K"),
    L(2031, 2, 26, 8, 14, 33))
kira_jpg = to_jpeg(synth_image("kira"), L(2031, 2, 11, 1, 2, 0), None, "nullsector // k", model="NeonChat avatar", make="NeonLabs")

# ================================================================== Downloads (+ deleted)
dl = f"{H}/Downloads"
dropper = inert_dropper()
zbuf = io.BytesIO()
with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr(zipfile.ZipInfo("pluck_update_2031/pluck_update_2031.exe", (2031, 2, 27, 23, 58, 2)), dropper)
    z.writestr(zipfile.ZipInfo("pluck_update_2031/README_K.txt", (2031, 2, 27, 23, 59, 40)),
               "stick label must be NEONDROP. exe only. sha256 below.\r\n" + hashlib.sha256(dropper).hexdigest() + "\r\n")
zip_bytes = zbuf.getvalue()
add(f"{dl}/pluck_update_2031.zip", zip_bytes, L(2031, 3, 12, 21, 30, 44))
add(f"{dl}/pluck_update_2031/pluck_update_2031.exe", dropper, L(2031, 3, 12, 21, 31, 2), L(2031, 2, 27, 23, 58, 2))
add(f"{dl}/pluck_update_2031/README_K.txt", "stick label must be NEONDROP. exe only. sha256 below.\r\n" + hashlib.sha256(dropper).hexdigest() + "\r\n",
    L(2031, 3, 12, 21, 31, 2), L(2031, 2, 27, 23, 59, 40))
add(f"{dl}/Helion3_U2_RCS_PumpSetpoints.pdf", pdf("HELION-3 UNIT 2 - RCS PUMP SETPOINT TABLE rev 14 (CONTROLLED L4)", [
    "CONTROLLED DOCUMENT - ARCADIA GRID CORP - DISTRIBUTION L4 ONLY", "Display group U2-RCS-OVW (HMI-07) / tag namespace U2.RCS.*",
    "[Training scenario: technical values intentionally omitted]", "Owner: I&C Engineering. Copy pulled from \\\\10.20.3.15\\hmi_share\\Unit2\\setpoints"],
    "Arcadia I&C", "controlled"), L(2031, 3, 10, 18, 5, 2), deleted=True)
add(f"{dl}/kira_avatar.jpg", kira_jpg, L(2031, 2, 11, 1, 2, 0), deleted=True)

# ================================================================== Desktop
desk = f"{H}/Desktop"
add(f"{desk}/payload_notes.md", """# notes (delete after)
- GLASSWING = display replay. arms 03:00. kill date 15 Mar.
- dropper hash checked w/ PowerShell. matches K's README.
- tested exe on deck once from E: (stupid) - nothing visible, hosts redirect to 10.66.6.6 so no beacon.
- Rook advance 5k received 01 Mar. rest 25k on confirm.
- Jun's badge photo sent to K 26 Feb (for the door log story).
- if this goes wrong: TOBI FIRST.
""", L(2031, 3, 12, 22, 31, 4), deleted=True)
add(f"{desk}/Tor Browser/Browser/firefox.exe.txt", "placeholder: Tor Browser binary not included in training image\r\n", L(2031, 2, 5, 23, 12))
add(f"{desk}/meet.ics", """BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//NeonChat//Calendar//EN\r\nBEGIN:VEVENT\r\nUID:nebula-0308@neonchat\r\n"""
    """DTSTART:20310308T200000Z\r\nDTEND:20310308T220000Z\r\nSUMMARY:noodles w/ K\r\nLOCATION:Ramen Nebula\\, Kessel Old Docks 7\r\n"""
    """DESCRIPTION:pink visor. bring phone. no laptop.\r\nGEO:54.0897;12.1316\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n""", L(2031, 3, 6, 22, 40))

# ================================================================== PowerShell history
add(f"{H}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", "\r\n".join([
    "Get-ChildItem E:\\", "Expand-Archive .\\Downloads\\pluck_update_2031.zip -DestinationPath .\\Downloads\\",
    "Get-FileHash .\\Downloads\\pluck_update_2031\\pluck_update_2031.exe -Algorithm SHA256",
    "Get-Content .\\Downloads\\pluck_update_2031\\README_K.txt",
    "Copy-Item .\\Downloads\\pluck_update_2031\\pluck_update_2031.exe E:\\", "Get-Volume -DriveLetter E",
    "Set-Volume -DriveLetter E -NewFileSystemLabel NEONDROP",
    "Test-NetConnection relay.nullsector.cyb -Port 8443",
    "notepad C:\\Windows\\System32\\drivers\\etc\\hosts",
    "Remove-Item .\\Desktop\\payload_notes.md",
    "Remove-Item .\\Downloads\\Helion3_U2_RCS_PumpSetpoints.pdf -Force",
    "wevtutil cl Security", "wevtutil cl \"Windows PowerShell\"",
    "Get-PSReadLineOption | Select HistorySavePath", ""]), L(2031, 3, 12, 21, 48), L(2031, 3, 14, 10, 19, 40))

# ================================================================== NeonChat
chat_dir = f"{H}/AppData/Roaming/NeonChat"
tmp = tempfile.mkdtemp()
dbp = os.path.join(tmp, "neonchat.db")
db = sqlite3.connect(dbp)
db.execute("PRAGMA secure_delete=OFF")
db.executescript("""CREATE TABLE contacts (id INTEGER PRIMARY KEY, handle TEXT, display TEXT, pubkey TEXT, added INTEGER);
CREATE TABLE messages (id INTEGER PRIMARY KEY, thread TEXT, sender TEXT, body TEXT, sent_utc INTEGER, attachment TEXT, read INTEGER);""")
ep = lambda t: int((t - dt.datetime(1970, 1, 1)).total_seconds())
for h, d_, k, t in [("@kira_null", "k", "nx-pk-77c1e0de", L(2031, 2, 10, 0, 40)), ("@rook", "Rook", "nx-pk-0b5e55ed", L(2031, 2, 28, 19, 5)),
                    ("@tobi_v", "Tobi", "nx-pk-70b1a11e", L(2030, 12, 1, 18, 0))]:
    db.execute("INSERT INTO contacts (handle,display,pubkey,added) VALUES (?,?,?,?)", (h, d_, k, ep(t)))
msgs = [
    ("kira", "@kira_null", "saw your post on chromeDEN. medical debt? we pay well for access, not for sabotage.", L(2031, 2, 10, 0, 41)),
    ("kira", "@v0ss_synth", "who is we", L(2031, 2, 10, 0, 49)),
    ("kira", "@kira_null", "people who want Arcadia to lose the east grid contract. a client with deep pockets. you'd like their benefits package.", L(2031, 2, 10, 0, 52)),
    ("kira", "@v0ss_synth", "HMI-07 is a museum piece. XP, an old toolbar that auto-updates from USB. nobody fixed it.", L(2031, 2, 18, 23, 2)),
    ("kira", "@kira_null", "perfect. bring me a photo of a supervisor badge. for the door-log story.", L(2031, 2, 18, 23, 6)),
    ("kira", "@v0ss_synth", "sent. Okafor. he's a decent guy, keep him out of it", L(2031, 2, 26, 8, 20)),
    ("rook", "@rook", "advance sent. 5k NEON. rest when the lights blink. - R", L(2031, 3, 1, 12, 0)),
    ("kira", "@kira_null", "Ramen Nebula, Saturday 21:00. pink visor. no laptop.", L(2031, 3, 6, 22, 35)),
    ("kira", "@kira_null", "drop is up: " + DROP_URL + "  pw-less. hash in README.", L(2031, 3, 12, 21, 25)),
    ("kira", "@v0ss_synth", "stick is ready. NEONDROP. maint window starts 22:00 tomorrow", L(2031, 3, 12, 22, 40)),
    ("kira", "@v0ss_synth", "it's in. HMI-07 took the 'update'. going back to the console", L(2031, 3, 13, 22, 44)),
    ("kira", "@kira_null", "armed 03:00. display is ours.", L(2031, 3, 14, 3, 1)),
    ("kira", "@v0ss_synth", "U2 TRIPPED. everyone screaming. east side is dark. you said nobody gets hurt", L(2031, 3, 14, 3, 21)),
    ("kira", "@kira_null", "nobody did. the plant did what plants do. wipe everything. Rook pays now.", L(2031, 3, 14, 3, 44)),
    ("rook", "@rook", "25k NEON sent. pleasure. - R", L(2031, 3, 14, 4, 5)),
    ("tobi", "@tobi_v", "clinic called, they say the invoice is settled?? M what did you do", L(2031, 3, 14, 18, 12)),
]
for th, s, b, t in msgs:
    db.execute("INSERT INTO messages (thread,sender,body,sent_utc,read) VALUES (?,?,?,?,1)", (th, s, b, ep(t)))
db.commit()
# messages Mara deleted inside the app (remain in free pages)
db.execute("DELETE FROM messages WHERE body LIKE '%badge%' OR body LIKE 'U2 TRIPPED%'")
db.commit(); db.close()
add(f"{chat_dir}/neonchat.db", open(dbp, "rb").read(), L(2031, 2, 10, 0, 40), L(2031, 3, 14, 10, 12, 55))
add(f"{H}/AppData/Local/NeonChat/NeonChat.exe.txt", "placeholder: NeonChat binary not included in training image\r\n", L(2031, 2, 10, 0, 38))
add(f"{H}/AppData/Roaming/NeonSync/wallet.json", json.dumps({
    "wallet": WALLET_MARA, "label": "v0ss main", "created": "2031-03-01T10:55:02Z",
    "tx": [{"txid": "7e1c9a0f4b2d86e3c5a91f00d2b7e4c6a8f0d1e3b5c7a9e2f4d6b8a0c2e4f6a8", "from": WALLET_ROOK, "amount": 5000, "time": "2031-03-01T11:58:40Z", "memo": "for the gear - R"},
           {"txid": "c0ffee11d00d2031a7b3e5f9d1c3a5e7f9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9", "from": WALLET_ROOK, "amount": 25000, "time": "2031-03-14T03:05:11Z", "memo": "lights out"},
           {"txid": "5a11c11e7e45a5e7c9a1b3d5f7e9c1a3b5d7f9e1c3a5b7d9f1e3c5a7b9d1f3e5", "to": "nx1qsynapse0clinic4k7", "amount": -29600, "time": "2031-03-14T11:02:40Z", "memo": "SH-2031-0217"}]},
    indent=1), L(2031, 3, 1, 10, 55, 2), L(2031, 3, 14, 11, 2, 40))

# ================================================================== e-mail (Thunderbird)
mail(TOBIAS, MAIL_PERSONAL, "the K4 is glitching again", "M,\n\nleft hand went numb twice today. Dr Ishikawa says the K4 lattice is failing and the K7 is the only option. 148k. I can't ask you for this.\n\nTobi", L(2031, 1, 28, 19, 10))
mail(CLINIC, MAIL_PERSONAL, "Invoice SH-2031-0217 - Synapse K7 procedure", "Dear Ms. Voss,\n\nplease find attached invoice SH-2031-0217 (148,000 CR), due 2031-03-31.\n\nSynapse Health Clinic - Billing",
     L(2031, 2, 3, 10, 0), attachments=[("Synapse_Invoice_SH-2031-0217.pdf", invoice, "application/pdf")])
mail(KIRA, MAIL_PERSONAL, "re: your post on chromeDEN", "v0ss,\n\nmoving this off the board. install NeonChat and add @kira_null. never mention Arcadia in mail again.\n\n- k",
     L(2031, 2, 9, 22, 15), ip="203.0.113.77", headers={"X-Originating-Relay": "nullsector-mx-03"})
mail(MAIL_PERSONAL, KIRA, "re: re: your post on chromeDEN", "ok. @v0ss_synth", L(2031, 2, 9, 22, 31), box="sent")
mail(HALDEN, MAIL_WORK + ", ic-staff@arcadia-grid.cyb", "Phishing / removable media reminder",
     "All,\n\nreminder: no personal USB media on OT assets. HMI-07 still has the legacy Pluck toolbar - CR-2031-044 is pending.\n\nDmitri Halden\nArcadia CSIRT", L(2031, 2, 20, 9, 0))
mail(ROOK, MAIL_PERSONAL, "gear", f"5k sent to {WALLET_MARA}. check NeonSync. the rest when the lights blink.\n- R", L(2031, 3, 1, 12, 2), ip="198.51.100.66",
     attachments=[("receipt.jpg", receipt, "image/jpeg")])
mail(MAIL_PERSONAL, JUN, "swap for the 13th?", "Jun,\n\ncan I take the I&C slot for the U2 maint window on the 13th? need the overtime.\n\nMara", L(2031, 2, 27, 18, 10), box="sent")
mail(JUN, MAIL_PERSONAL, "re: swap for the 13th?", "sure, roster updated. bring coffee. - Jun", L(2031, 2, 27, 18, 44))
mail(MAIL_PERSONAL, KIRA, "photos", "the ones you asked for. last time I use mail for this.", L(2031, 3, 3, 7, 1), box="sent",
     attachments=[("IMG_20310303_062744.jpg", photo(src("control_room.jpg"), L(2031, 3, 3, 6, 27, 44), GPS_PLANT, "U2 overview - HMI-07 is the 3rd screen") if src("control_room.jpg") else b"", "image/jpeg")])
mail(HALDEN, "ic-staff@arcadia-grid.cyb", "URGENT: U2 trip 03:12 - preservation notice",
     "All I&C staff,\n\nUnit 2 tripped at 03:12. Safety systems performed as designed. Operator display HMI-07 showed nominal values while field instruments did not.\n"
     "Do NOT delete, wipe or reinstall anything. Bring all personal and company USB media to CSIRT (Bldg C, room 3.14) by 14:00. Interviews start 15:00.\n\nDmitri Halden, CSIRT lead", L(2031, 3, 14, 9, 2))
mail(KUROGANE, MAIL_PERSONAL, "Offer: Senior Grid Systems Engineer - Kurogane Dynamics",
     "Dear Ms. Voss,\n\nfollowing a recommendation from a mutual contact, we are pleased to offer you the position of Senior Grid Systems Engineer, start 2031-04-01, "
     "including full family medical coverage (neuroprosthetics included).\n\nKurogane Dynamics - Talent", L(2031, 3, 14, 11, 30))
mail(MAIL_PERSONAL, TOBIAS, "it's paid", "Tobi, the clinic is paid. don't ask. book the K7 date. - M", L(2031, 3, 14, 11, 10), box="sent")
inbox = b"".join(b for _, b in sorted(MBOX_IN))
sent = b"".join(b for _, b in sorted(MBOX_SENT))
add(f"{TB}/Inbox", inbox, L(2030, 11, 3, 10), L(2031, 3, 14, 11, 31, 2))
add(f"{TB}/Sent", sent, L(2030, 11, 3, 10), L(2031, 3, 14, 11, 10, 9))
add(f"{H}/AppData/Roaming/Thunderbird/profiles.ini", "[Profile0]\r\nName=default-release\r\nIsRelative=1\r\nPath=Profiles/q3m8lumen.default-release\r\nDefault=1\r\n", L(2030, 11, 3, 10))

# ================================================================== Firefox
fdir = tempfile.mkdtemp()
visits = [(L(2031, 2, 14, 21, 0) + dt.timedelta(minutes=i * 3), u, t) for i, (u, t) in enumerate([
    ("https://www.searx.cyb/search?q=neural+implant+K7+cost", "neural implant K7 cost - SearX"),
    ("https://synapsehealth.cyb/procedures/k7", "Synapse K7 Lattice | Synapse Health"),
    ("https://www.searx.cyb/search?q=debt+relief+medical+neo-kessel", "debt relief medical neo-kessel - SearX"),
    ("https://www.searx.cyb/search?q=Kurogane+Dynamics+careers", "Kurogane Dynamics careers - SearX"),
    ("https://careers.kurogane-dyn.cyb/grid-systems", "Grid Systems Engineering | Kurogane Dynamics"),
    ("https://www.searx.cyb/search?q=arcadia+grid+east+contract+renewal+2031", "arcadia grid east contract renewal 2031 - SearX"),
    ("https://news.neokessel.cyb/business/arcadia-east-grid-contract-vote-april", "City council to vote on east grid contract in April | NK News"),
])] + [
    (L(2031, 2, 18, 22, 40), "https://www.searx.cyb/search?q=windows+xp+removable+media+autorun+toolbar+updater", "windows xp removable media autorun toolbar updater - SearX"),
    (L(2031, 2, 18, 22, 44), "https://www.searx.cyb/search?q=is+selling+access+to+your+employer+a+felony", "is selling access to your employer a felony - SearX"),
    (L(2031, 2, 18, 22, 47), "https://law.neokessel.cyb/criminal-code/critical-infrastructure-sabotage", "Critical Infrastructure Sabotage - NK Criminal Code §88b"),
    (L(2031, 3, 1, 11, 59), "https://wallet.neonsync.cyb/tx/7e1c9a0f4b2d86e3c5a91f00d2b7e4c6a8f0d1e3b5c7a9e2f4d6b8a0c2e4f6a8", "NeonSync explorer - tx 7e1c9a0f..."),
    (L(2031, 3, 8, 20, 55), "https://www.searx.cyb/search?q=ramen+nebula+old+docks", "ramen nebula old docks - SearX"),
    (L(2031, 3, 12, 21, 26), "https://drop.nullsector.cyb/f/7QxR2/", "nullsector drop // 7QxR2"),
    (L(2031, 3, 12, 21, 30), DROP_URL, "pluck_update_2031.zip"),
    (L(2031, 3, 14, 3, 30), "https://news.neokessel.cyb/live/east-side-blackout", "LIVE: East side blackout after Helion-3 trip | NK News"),
    (L(2031, 3, 14, 3, 52), "https://www.searx.cyb/search?q=helion-3+trip+cause", "helion-3 trip cause - SearX"),
    (L(2031, 3, 14, 9, 40), "https://www.searx.cyb/search?q=how+to+permanently+delete+files+windows+forensics", "how to permanently delete files windows forensics - SearX"),
    (L(2031, 3, 14, 9, 43), "https://www.searx.cyb/search?q=does+ccleaner+remove+usb+history", "does ccleaner remove usb history - SearX"),
    (L(2031, 3, 14, 9, 47), "https://www.searx.cyb/search?q=extradition+treaty+neo-kessel+kurogane+free+zone", "extradition treaty neo-kessel kurogane free zone - SearX"),
    (L(2031, 3, 14, 11, 0), "https://wallet.neonsync.cyb/tx/c0ffee11d00d2031a7b3e5f9d1c3a5e7f9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9", "NeonSync explorer - tx c0ffee11..."),
    (L(2031, 3, 14, 11, 2), "https://pay.synapsehealth.cyb/invoice/SH-2031-0217/paid", "Invoice SH-2031-0217 - PAID | Synapse Health"),
]
bms = [(L(2031, 2, 14, 21, 15), "https://careers.kurogane-dyn.cyb/grid-systems", "Kurogane - Grid Systems", 3),
       (L(2031, 2, 14, 21, 2), "https://synapsehealth.cyb/procedures/k7", "Synapse K7", 3),
       (L(2031, 3, 1, 11, 59), "https://wallet.neonsync.cyb/", "NeonSync wallet", 3),
       (L(2031, 2, 1, 20, 0), "https://radio.synthwave.cyb/live", "Synthwave Radio NK", 2),
       (L(2031, 2, 18, 22, 47), "https://law.neokessel.cyb/criminal-code/critical-infrastructure-sabotage", "NK Criminal Code 88b", 5)]
downloads = [(L(2031, 3, 12, 21, 30, 44), DROP_URL, f"C:\\Users\\{USER}\\Downloads\\pluck_update_2031.zip", len(zip_bytes)),
             (L(2031, 2, 3, 10, 12), "https://synapsehealth.cyb/billing/SH-2031-0217.pdf", f"C:\\Users\\{USER}\\Documents\\Synapse_Invoice_SH-2031-0217.pdf", len(invoice))]
firefox_places(os.path.join(fdir, "places.sqlite"), visits, bms, downloads)
firefox_aux(fdir, [(L(2031, 3, 12, 21, 26), ".nullsector.cyb", "drop_session", "v0ss:7QxR2:0e1f"),
                   (L(2031, 3, 14, 11, 2), ".synapsehealth.cyb", "patient", "T.VOSS-0217"),
                   (L(2031, 2, 14, 21, 12), ".kurogane-dyn.cyb", "talent_ref", "KIRA-REF-0314")],
            [(L(2031, 3, 1, 11, 58), "wallet_address", WALLET_MARA, 4), (L(2031, 3, 12, 21, 27), "drop_code", "7QxR2", 1),
             (L(2031, 2, 14, 21, 10), "email", MAIL_PERSONAL, 6), (L(2031, 3, 14, 11, 1), "invoice_no", "SH-2031-0217", 2)])
for f in ("places.sqlite", "cookies.sqlite", "formhistory.sqlite"):
    add(f"{FF}/{f}", open(os.path.join(fdir, f), "rb").read(), L(2030, 11, 3, 9), L(2031, 3, 14, 11, 2, 30))

# Tor Browser (not auto-parsed by Autopsy: path has no 'Firefox')
tdir = tempfile.mkdtemp()
onion = lambda s: f"http://{s}.onion"
CHROMEDEN = onion("chromeden7k2xq4vplmw3e5fy6gb8hn9js0kdr1ta2ub3vc4wd5xe6yf7zg")
tvisits = [
    (L(2031, 2, 5, 23, 14), CHROMEDEN + "/", "chromeDEN // the underground"),
    (L(2031, 2, 5, 23, 30), CHROMEDEN + "/board/jobs/new", "chromeDEN - post: 'I&C engineer, power sector, need quick credits'"),
    (L(2031, 2, 9, 21, 50), CHROMEDEN + "/u/v0ss/inbox", "chromeDEN - inbox (1 new from k1ra)"),
    (L(2031, 2, 9, 21, 52), CHROMEDEN + "/u/k1ra", "chromeDEN - profile k1ra [verified netrunner, 41 contracts]"),
    (L(2031, 2, 22, 0, 10), onion("glasswing4sale9a8b7c6d5e4f3g2h1i0j9k8l7m6n5o4p3q2r1s0t9u8v") + "/", "GLASSWING - display replay toolkit (invite only)"),
    (L(2031, 3, 13, 23, 59), CHROMEDEN + "/board/ot/thread/88412", "chromeDEN - 'anyone know what's up with Helion-3?'"),
]
firefox_places(os.path.join(tdir, "places.sqlite"), tvisits, [], [])
add(f"{TOR}/places.sqlite", open(os.path.join(tdir, "places.sqlite"), "rb").read(), L(2031, 2, 5, 23, 12), L(2031, 3, 13, 23, 59, 2))

# ================================================================== misc user files
# real Windows shortcut files (MS-SHLLINK), host data scrubbed by fix_lnk.py
RECENT = f"{H}/AppData/Roaming/Microsoft/Windows/Recent"
for _name, _when in [("RCS_pumps_rev14.pdf.lnk", L(2031, 3, 10, 18, 4, 11)), ("NEONDROP (E).lnk", L(2031, 3, 12, 21, 49, 30)),
                     ("pluck_update_2031.exe.lnk", L(2031, 3, 12, 22, 3, 55)), ("payload_notes.md.lnk", L(2031, 3, 12, 22, 31, 4)),
                     ("kira_instructions.txt.lnk", L(2031, 3, 12, 21, 31, 40))]:
    add(f"{RECENT}/{_name}", open(os.path.join(BUILD, "lnk_fixed", _name), "rb").read(), _when)
add(f"{H}/Videos/desktop.ini", "[.ShellClassInfo]\r\n", L(2030, 11, 2, 14, 21))
add(f"{H}/Music/neon_rain_demo.wav.txt", "placeholder for audio demo (not included)\r\n", L(2031, 2, 2, 23, 0))

# Windows event logs (generated by gen_evtx.py, validated with Get-WinEvent + python-evtx)
EVTX_DIR = os.path.join(BUILD, "evtx_m0")
for _f in sorted(os.listdir(EVTX_DIR)):
    _mt = {"Security.evtx": L(2031, 3, 15, 0, 12, 30), "Windows PowerShell.evtx": L(2031, 3, 14, 10, 19, 52)}.get(_f, L(2031, 3, 15, 0, 12, 44))
    add(f"Windows/System32/winevt/Logs/{_f}", open(os.path.join(EVTX_DIR, _f), "rb").read(), L(2030, 11, 2, 14, 7), _mt)

# Prefetch (SCCA v30, MAM-compressed; generated by gen_prefetch.py, validated with libscca)
PF_DIR = os.path.join(BUILD, "pf_out2")
for _f, _last in json.load(open(os.path.join(PF_DIR, "index.json"))):
    _t = datetime.datetime.fromisoformat(_last)
    add(f"Windows/Prefetch/{_f}", open(os.path.join(PF_DIR, _f), "rb").read(), _t - datetime.timedelta(days=0, seconds=10), _t + datetime.timedelta(seconds=10))

# hidden, base64-encoded credential note (FAT hidden attribute)
_secret = chr(10).join(["chromeDEN login: v0ss / Tobi-K7-forever!", "NeonSync seed (partial): neon ramen chrome lungs coolant visor ... (rest in head)", "Rook meet fallback: Old Docks 7, back door, Thursdays 23:00", ""])
add(f"{H}/AppData/Local/Temp/~nx7.tmp", base64.b64encode(_secret.encode()).decode(), L(2031, 2, 9, 22, 40), L(2031, 3, 1, 12, 10))
HIDDEN = {f"{H}/AppData/Local/Temp/~nx7.tmp"}

# ================================================================== build image
img = Fat32Image(512, "VOSSDECK", volume_id=0x2031C0DE)
for path, data, times, deleted in ENTRIES:
    parent = "/".join(path.split("/")[:-1])
    img.mkdir(parent, times)
    img.add_file(path, data, times, deleted=deleted, attr=0x22 if path in HIDDEN else None)
info = img.write(OUT)
print("image:", OUT, info, "entries:", len(ENTRIES))
json.dump([{"path": p, "size": len(d), "deleted": dl_, "c": t[0].isoformat(), "m": t[1].isoformat()} for p, d, t, dl_ in ENTRIES],
          open(os.path.join(BUILD, "manifest.json"), "w"), indent=1)
open(os.path.join(BUILD, "dropper_sha256.txt"), "w").write(hashlib.sha256(dropper).hexdigest())
