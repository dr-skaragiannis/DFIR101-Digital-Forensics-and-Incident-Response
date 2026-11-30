"""Assemble the FSOC-ARCADE-02 evidence image (FAT32 in MBR) for the FIVE/NINE scenario."""
import base64, hashlib, json, os, sqlite3, struct, subprocess, sys, tempfile
from gen_content import *
from synth import synth
from fat32 import Fat32Image

BUILD = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.join(BUILD, "img_src")
OUT = sys.argv[1]
H = HOME
FF = f"{H}/AppData/Roaming/Mozilla/Firefox/Profiles/x9fs0c13.default"
TOR = f"{H}/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default"
TB = f"{H}/AppData/Roaming/Thunderbird/Profiles/r0b0t5ec.default/Mail/mail.cypherbox.net"
T0 = L(2015, 3, 30, 22, 4)
src = lambda n: os.path.join(IMG, n)


def hive_bytes(name, internal):
    b = bytearray(open(os.path.join(BUILD, "hives", name), "rb").read())
    b[0x30:0x70] = internal[-31:].encode("utf-16-le").ljust(64, b"\0")
    x = 0
    for i in range(0, 0x1FC, 4):
        x ^= struct.unpack_from("<I", b, i)[0]
    struct.pack_into("<I", b, 0x1FC, x)
    return bytes(b)


# ================================================================== system files
for hv in ("SYSTEM", "SOFTWARE"):
    add(f"Windows/System32/config/{hv}", hive_bytes(hv, f"\\SystemRoot\\System32\\Config\\{hv}"), T0, L(2015, 5, 11, 23, 41, 37))
add(f"{H}/NTUSER.DAT", hive_bytes("NTUSER.DAT", f"\\??\\C:\\Users\\{USER}\\ntuser.dat"), L(2015, 3, 30, 22, 20), L(2015, 5, 11, 23, 41, 30))
add("Windows/System32/drivers/etc/hosts",
    "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# localhost name resolution is handled within DNS itself.\r\n"
    "#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n\r\n"
    "# no phoning home after 05/09\r\n0.0.0.0\tedr.allsafe.com\r\n0.0.0.0\tupdate.allsafe.com\r\n0.0.0.0\ttelemetry.e-corp-usa.com\r\n",
    T0, L(2015, 5, 10, 22, 40, 12))
setupapi = f"""[Device Install Log]
     OS Version = 6.3.9600
     Service Pack = 0.0
     Suite = 0x0100
     ProductType = 1
     Architecture = amd64

>>>  [Device Install (Hardware initiated) - USB\\VID_0951&PID_1666\\{KINGSTON_SN}]
>>>  Section start 2015/04/02 15:30:02.118
     ump: Creating Install Process: DrvInst.exe 15:30:02.124
<<<  Section end 2015/04/02 15:30:05.903
<<<  [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USB\\VID_18D1&PID_4EE1\\{PHONE_SN}]
>>>  Section start 2015/04/18 19:55:06.031
     dvi: Device Description: Nexus 5
<<<  Section end 2015/04/18 19:55:10.640
<<<  [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USB\\VID_8564&PID_4000\\{SD_READER_SN}]
>>>  Section start 2015/04/26 17:14:07.876
     ump: Creating Install Process: DrvInst.exe 17:14:07.880
     dvi: Device Description: Transcend RDF5 USB 3.0 Card Reader
<<<  Section end 2015/04/26 17:14:09.990
<<<  [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_Generic&Prod_STORAGE_DEVICE&Rev_1404\\{SD_READER_SN}&0]
>>>  Section start 2015/04/26 17:14:10.512
     dvi: Device Description: Generic STORAGE DEVICE USB Device
<<<  Section end 2015/04/26 17:14:12.018
<<<  [Exit status: SUCCESS]
"""
add("Windows/INF/setupapi.dev.log", setupapi.replace("\n", "\r\n"), T0, L(2015, 4, 26, 17, 14, 12))

# ================================================================== Documents
docs = f"{H}/Documents"
notes_live = """ALLSAFE CYBERSECURITY - INCIDENT NOTES (E. Alderson)
Client: E Corp            Asset: CS30 (10.31.7.30)            Ticket: ASC-15-0414-DDOS

2015-04-15 00:40  DDoS against E Corp public front-end mitigated (rate limiting + upstream scrubbing).
2015-04-15 01:42  RDP to CS30 to check why it kept crashing.
2015-04-15 02:05  Found rootkit components on CS30 + data file "fsociety00.dat" and a readme.
2015-04-15 02:20  Rootkit removed. Server rebooted clean.
2015-04-15 02:31  ATTRIBUTION: outbound connection in the CS30 log goes to 198.51.100.84.
                  WHOIS/ISP lookup -> residential line registered to TERRY COLBY (E Corp CTO).
Recommendation: escalate to E Corp legal + FBI. Preserve CS30 image.
"""
add(f"{docs}/cs30_incident_notes.txt", notes_live.replace("\n", "\r\n"), L(2015, 4, 15, 2, 31), L(2015, 4, 16, 9, 12, 40))
notes_orig = """cs30 - what actually happened (for me only)

- fsociety00.dat + readme on CS30. readme basically says: leave this file alone.
- real C2 / egress in the log = 203.0.113.22 (that's them, not some exec).
- I kept the .dat. I did NOT delete it.
- I edited the log line + the readme so the trail leads to 198.51.100.84 = Colby's home line.
- Colby signed off on the Washington Township cover-up. let him explain this one.
- nobody at Allsafe will check twice. Gideon trusts me.
"""
add(f"{docs}/cs30_incident_notes_ORIG.txt", notes_orig.replace("\n", "\r\n"), L(2015, 4, 15, 2, 12), L(2015, 4, 15, 2, 29, 10), deleted=True)
add(f"{docs}/journal_0510.txt", """to whoever finds this,

it worked. or it started to. the tapes are gone, the primaries are locked, and the city is outside cheering at screens.
I keep counting days I don't remember. Darlene says I was here the whole time. the logs say I ran things I don't remember running.
Krista asked me last week who I talk to when I'm alone. I didn't answer.
qwerty needs food. feed qwerty.
""".replace("\n", "\r\n"), L(2015, 5, 10, 3, 2, 11), L(2015, 5, 11, 23, 10, 40))
annual = pdf("E Corp - 2014 Annual Report (excerpt)", [
    "E CORP  -  Consolidated Annual Report 2014 (training excerpt, fictional)",
    "Consumer credit portfolio: 70% of U.S. consumer debt serviced through E Corp subsidiaries.",
    "Disaster recovery: offline tape backups replicated weekly to Steel Mountain secure storage (SM-NY1).",
    "Litigation: Washington Township environmental class action - management considers exposure immaterial.",
    "Executive team: Phillip Price (CEO), Terry Colby (CTO), Tyrell Wellick (SVP Technology)."], "E Corp Investor Relations", "annual report")
add(f"{H}/Downloads/ecorp_annual_report_2014.pdf", annual, L(2015, 4, 20, 22, 14, 3))

# encrypted archive (ARG) - 7-Zip AES-256 with encrypted headers
five_nine = """DAY ZERO - 05/09/2015

STAGE 1  Steel Mountain SM-NY1. Pi (planted 04/28 by "Sam Sepiol") drives the climate controller.
         Vault B (E Corp racks 7-12) overheats -> offline tapes unreadable. No backups left.
STAGE 2  Dark Army runs the encryption stage on the E Corp primary data centers at the same hour.
         WR keeps the key material. We never touch it.
STAGE 3  broadcast_v3 goes out at 22:00. Then everyone goes dark.

Payment / reciprocity: none. DA wanted the CS30 attribution to stay on Colby.

FLAG: FSOC{d4y_z3r0_th3_t4p3s_4r3_g0n3}
"""
tmpd = tempfile.mkdtemp()
open(os.path.join(tmpd, "five_nine.txt"), "w", newline="\r\n").write(five_nine)
open(os.path.join(tmpd, "wr_contact.txt"), "w", newline="\r\n").write("DA liaison: DA_cisco (IRC, query only)\nprincipal: WR\nnever say the full name. never meet without D.\n")
for f in ("five_nine.txt", "wr_contact.txt"):
    t = (L(2015, 5, 9, 20, 58) - dt.datetime(1970, 1, 1)).total_seconds()
    os.utime(os.path.join(tmpd, f), (t, t))
arc = os.path.join(tmpd, "keys.7z")
subprocess.run([r"C:\Program Files\7-Zip\7z.exe", "a", "-t7z", "-mhe=on", f"-p{ARCHIVE_PW}", arc, "five_nine.txt", "wr_contact.txt"],
               cwd=tmpd, check=True, capture_output=True)
add(f"{docs}/backup/keys.7z", open(arc, "rb").read(), L(2015, 5, 9, 21, 7, 33))

# ================================================================== Pictures (EXIF + GPS)
pics = f"{H}/Pictures/Camera Roll"
shots = [  # (source, name, utc, gps, comment)
    ("subway_car.jpg", "IMG_20150416_231402.jpg", L(2015, 4, 16, 23, 14, 2), (40.71830, -73.98745), "he sat down next to me. nobody else saw him?"),
    ("coney_arcade.jpg", "IMG_20150418_201733.jpg", L(2015, 4, 18, 20, 17, 33), GPS_ARCADE, "home base. the sign is missing letters"),
    ("coney_boardwalk.jpg", "IMG_20150419_101120.jpg", L(2015, 4, 19, 10, 11, 20), (40.57270, -73.97950), None),
    ("raspberry_pi.jpg", "IMG_20150426_213302.jpg", L(2015, 4, 26, 21, 33, 2), GPS_APT, "thermo build - 2B"),
    ("tape_library.jpg", "IMG_20150428_142611.jpg", L(2015, 4, 28, 14, 26, 11), GPS_STEEL, "vault B. racks 7-12 = E Corp"),
    ("goldfish.jpg", "IMG_20150503_090144.jpg", L(2015, 5, 3, 9, 1, 44), GPS_APT, "qwerty"),
    ("times_square.jpg", "IMG_20150509_225807.jpg", L(2015, 5, 9, 22, 58, 7), (40.75800, -73.98550), "they're watching it on every screen"),
]
for s, name, when, gps, comment in shots:
    add(f"{pics}/{name}", photo(src(s), when, gps, comment), when)
add(f"{pics}/IMG_20150426_221510.jpg", to_jpeg(synth("sdcard"), L(2015, 4, 26, 22, 15, 10), GPS_APT, "STLMTN card ready"), L(2015, 4, 26, 22, 15, 10))
add(f"{pics}/IMG_20150428_150212.jpg", to_jpeg(synth("visitor_badge"), L(2015, 4, 28, 15, 2, 12), GPS_STEEL, "they printed it. I'm Sam now."), L(2015, 4, 28, 15, 2, 12))
add(f"{H}/Pictures/fsociety_broadcast_v3.png", to_png(synth("manifesto")), L(2015, 5, 6, 1, 20, 4))
# extension mismatch (ARG): floor plan PNG renamed to an episode title
fp = to_png(synth("floorplan"))
add(f"{H}/Videos/{EPISODE_FILE}", fp, L(2015, 4, 28, 22, 11, 3))
add(f"{H}/Videos/desktop.ini", "[.ShellClassInfo]\r\n", L(2015, 3, 30, 22, 21))

# ================================================================== Recycle Bin
RB = f"$Recycle.Bin/{SID}"
wb = to_png(synth("whiteboard"))
vcf = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Tyrell Wellick\r\nORG:E Corp\r\nTITLE:Senior Vice President of Technology (acting CTO candidate)\r\n" \
      f"EMAIL:{TYRELL}\r\nTEL;TYPE=CELL:+1-212-555-0142\r\nNOTE:met at the bar near Allsafe 05/03. knows about CS30. wants in. DO NOT TRUST.\r\nEND:VCARD\r\n"
add(f"{RB}/desktop.ini", "[.ShellClassInfo]\r\nCLSID={645FF040-5081-101B-9F08-00AA002F954E}\r\n", L(2015, 3, 30, 22, 21))
add(f"{RB}/$IZ9D0ZR.png", recycle_i(f"C:\\Users\\{USER}\\Pictures\\whiteboard_dayzero.png", len(wb), L(2015, 5, 11, 23, 14, 51)), L(2015, 5, 11, 23, 14, 51))
add(f"{RB}/$RZ9D0ZR.png", wb, L(2015, 5, 7, 0, 3, 40))
add(f"{RB}/$IT7W3LL.vcf", recycle_i(f"C:\\Users\\{USER}\\Documents\\Tyrell Wellick.vcf", len(vcf), L(2015, 5, 11, 23, 15, 20)), L(2015, 5, 11, 23, 15, 20))
add(f"{RB}/$RT7W3LL.vcf", vcf, L(2015, 5, 3, 23, 50, 2))

# ================================================================== Downloads
dl = f"{H}/Downloads"
add(f"{dl}/Win32DiskImager-0.9.5/Win32DiskImager.exe.txt", "placeholder: binary not included in training image\r\n", L(2015, 4, 26, 21, 20, 2))
add(f"{dl}/2015-02-16-raspbian-wheezy.zip.txt", "placeholder: 1 GB Raspbian image not included in training image\r\n"
    "SHA1 (original) = 1d8c7f2f5c0c8f0b3d2e57e7a0c0d3c2b1a0f509\r\n", L(2015, 4, 26, 21, 5, 40))
brochure = pdf("Steel Mountain - Secure Data Storage", [
    "STEEL MOUNTAIN  -  Secure Data Storage (fictional)", "Facility SM-NY1, Manhattan: climate-controlled vaults for magnetic tape, film and paper records.",
    "Guided tours for prospective clients by appointment. Government-issued ID required.",
    "Environmental control: redundant HVAC, temperature held at 18 C +/- 1 C; humidity 40%.",
    "Visitor Wi-Fi: SteelMountain-Visitor (internet only)."], "Steel Mountain Marketing", "brochure")
add(f"{dl}/SteelMountain_brochure.pdf", brochure, L(2015, 4, 22, 21, 40, 2), deleted=True)

# ================================================================== Desktop
desk = f"{H}/Desktop"
add(f"{desk}/Tor Browser/Browser/firefox.exe.txt", "placeholder: Tor Browser binary not included in training image\r\n", L(2015, 4, 1, 21, 2))
add(f"{desk}/krista.ics", "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Mozilla.org/NONSGML Mozilla Calendar V1.1//EN\r\nBEGIN:VEVENT\r\n"
    "UID:kg-0505@kristagordon\r\nDTSTART:20150505T220000Z\r\nDTEND:20150505T225000Z\r\nSUMMARY:Krista - session\r\n"
    "LOCATION:Krista Gordon LCSW\\, Manhattan\r\nDESCRIPTION:don't mention the arcade.\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", L(2015, 5, 4, 20, 2))

# ================================================================== PowerShell history
add(f"{H}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", "\r\n".join([
    "Get-Disk", "Get-FileHash .\\Downloads\\2015-02-16-raspbian-wheezy.zip -Algorithm SHA1",
    "Set-Volume -DriveLetter E -NewFileSystemLabel STLMTN", "Copy-Item .\\Documents\\pi\\thermo.py E:\\boot\\",
    "Test-NetConnection 10.31.7.30 -Port 3389",
    "& 'C:\\Program Files\\7-Zip\\7z.exe' a -t7z -mhe=on -p .\\Documents\\backup\\keys.7z .\\five_nine.txt .\\wr_contact.txt",
    "Remove-Item .\\five_nine.txt, .\\wr_contact.txt",
    "notepad C:\\Windows\\System32\\drivers\\etc\\hosts",
    "Remove-Item .\\Documents\\cs30_incident_notes_ORIG.txt",
    "Remove-Item .\\Downloads\\SteelMountain_brochure.pdf -Force",
    "Remove-Item .\\Documents\\pi -Recurse -Force",
    "wevtutil cl Security", "wevtutil cl System", "wevtutil cl \"Windows PowerShell\"",
    "Clear-History", ""]), L(2015, 4, 26, 21, 10), L(2015, 5, 11, 23, 30, 2))

# ================================================================== HexChat (IRC) logs
def irc(lines, day):
    out = [f"**** BEGIN LOGGING AT {day}", ""]
    for t, nick, msg in lines:
        lt = local(t)
        out.append(f"{lt.strftime('%b %d %H:%M:%S')} <{nick}>\t{msg}")
    out += ["**** ENDING LOGGING", ""]
    return "\n".join(out)


chan = [
    (L(2015, 4, 17, 22, 1, 4), "mr_robot", "everyone, this is the one I told you about. samsepi0l."),
    (L(2015, 4, 17, 22, 1, 40), "D0loresH4ze", "took you long enough. welcome to the arcade"),
    (L(2015, 4, 17, 22, 2, 12), "samsepi0l", "I left your file on CS30. I didn't have to."),
    (L(2015, 4, 17, 22, 3, 2), "trenton", "we know. and you pointed it at Colby. that was not the plan"),
    (L(2015, 4, 17, 22, 3, 30), "samsepi0l", "it is now. nobody looks for us while they look at him"),
    (L(2015, 4, 21, 23, 40, 5), "mr_robot", "E Corp keeps offline backups on tape. Steel Mountain, SM-NY1. kill the tapes or nothing else matters"),
    (L(2015, 4, 21, 23, 41, 50), "romero", "climate controller in that place is networked. if a box sits on that segment it can push the temp up"),
    (L(2015, 4, 21, 23, 42, 31), "mobley", "someone has to walk in and plant it. a tour, a fake client"),
    (L(2015, 4, 21, 23, 43, 2), "samsepi0l", "I'll do it. I need a name that isn't mine"),
    (L(2015, 4, 28, 19, 30, 44), "samsepi0l", "Pi is behind the panel in climate ctrl, floor 2. tour guide never noticed"),
    (L(2015, 4, 28, 19, 31, 20), "D0loresH4ze", "holy shit. ok. stage 1 is real"),
    (L(2015, 5, 5, 1, 2, 9), "D0loresH4ze", "Dark Army said yes. they handle the encryption on the primaries. same hour"),
    (L(2015, 5, 5, 1, 3, 30), "trenton", "we're trusting people we've never seen"),
    (L(2015, 5, 5, 1, 4, 2), "mr_robot", "we don't have the reach for the primaries. they do. 05/09"),
    (L(2015, 5, 10, 1, 10, 2), "mobley", "it's on every channel. E Corp is dark"),
    (L(2015, 5, 10, 1, 12, 40), "D0loresH4ze", "wipe the arcade boxes. all of them. now"),
]
query = [
    (L(2015, 5, 4, 3, 10, 2), "DA_cisco", "D says you are the one who did CS30"),
    (L(2015, 5, 4, 3, 11, 30), "samsepi0l", "who am I talking to"),
    (L(2015, 5, 4, 3, 12, 2), "DA_cisco", "a liaison. WR is interested. keep the Colby story alive, it helps everyone"),
    (L(2015, 5, 4, 3, 13, 44), "DA_cisco", "stage two is ours. you never see the keys"),
]
HX = f"{H}/AppData/Roaming/HexChat"
add(f"{HX}/logs/fsoc/#fsociety.log", irc(chan, "Fri Apr 17 21:58:40 2015"), L(2015, 4, 17, 22, 0), L(2015, 5, 10, 1, 12, 40))
add(f"{HX}/logs/fsoc/da_cisco.log", irc(query, "Mon May 04 03:09:58 2015"), L(2015, 5, 4, 3, 10), L(2015, 5, 4, 3, 13, 44))
add(f"{HX}/servlist.conf", f"v=2.10.2\n\nN=fsoc\nI=samsepi0l\ni=samsepi0l_\nU=sam\nS={IRC_NET}/6697\nJ=#fsociety\nF=19\nD=0\n", L(2015, 4, 1, 20, 0))

# ================================================================== e-mail (Thunderbird)
mail(GIDEON, MAIL, "CS30 - thank you (and a question)",
     "Elliot,\n\nE Corp is very happy with last night. I'm looking at your notes - you mention a file left behind on CS30 named fsociety00.dat. "
     "Who or what is \"fsociety\"? E Corp will ask.\nPlease send me the full report by Friday.\n\nThanks,\nGideon Goddard\nCEO, Allsafe Cybersecurity",
     L(2015, 4, 15, 13, 2), ip="192.0.2.41")
mail(MAIL, GIDEON, "re: CS30 - thank you (and a question)",
     "Gideon,\n\nattached. The attacker's outbound connection resolves to a residential line registered to Terry Colby. "
     "I recommend escalation to E Corp legal and the FBI.\n\nElliot", L(2015, 4, 16, 13, 14), box="sent",
     attachments=[("cs30_incident_notes.txt", notes_live.encode(), "text/plain")])
mail(ANGELA, MAIL, "did you see the news?",
     "Elliot,\n\nthey arrested Terry Colby this morning. Colby. The same man who signed the Washington Township memos.\n"
     "I keep thinking about my mom, and your dad. Maybe this is the first time anyone at E Corp pays for it.\n"
     "Ollie says I'm obsessing. Lunch tomorrow?\n\nAngela", L(2015, 4, 24, 12, 40), ip="192.0.2.41")
mail(TYRELL, MAIL, "We should talk",
     "Elliot,\n\nI enjoyed our conversation. I understand CS30 better than your CEO does, and I think you understand it better than you told him.\n"
     "E Corp is about to need a new CTO. People who help me now will be remembered.\nDinner, Thursday? My driver can pick you up.\n\nTyrell Wellick\nSVP Technology, E Corp",
     L(2015, 5, 2, 20, 31), ip="198.51.100.200")
mail(KRISTA, MAIL, "Appointment reminder - Tue 5 May, 6:00 PM",
     "Hello Elliot,\n\nthis is a reminder of your session on Tuesday, May 5 at 6:00 PM.\n\nKrista Gordon, LCSW", L(2015, 5, 4, 14, 0))
mail(DARLENE, MAIL, "tomorrow",
     "arcade. 9pm. bring the stick with the cfg tool. don't take the subway, take a cab and pay cash.\nand eat something.\n-D",
     L(2015, 5, 8, 23, 50), ip="203.0.113.22", headers={"X-Originating-IP": "[203.0.113.22]"})
mail(MAIL, DARLENE, "re: tomorrow", "ok.", L(2015, 5, 8, 23, 58), box="sent")
mail(GIDEON, MAIL, "Are you OK? FBI asking about CS30",
     "Elliot,\n\nan FBI agent, Dominique DiPierro, called me about the CS30 report and the Colby attribution. "
     "She asked who had access to the server that night. I said you. Please call me.\n\nGideon", L(2015, 5, 10, 21, 30), ip="192.0.2.41")
inbox = b"".join(b for _, b in sorted(MBOX_IN))
sent = b"".join(b for _, b in sorted(MBOX_SENT))
add(f"{TB}/Inbox", inbox, L(2015, 3, 31, 10), L(2015, 5, 10, 21, 40, 3))
add(f"{TB}/Sent", sent, L(2015, 3, 31, 10), L(2015, 5, 8, 23, 58, 9))
add(f"{H}/AppData/Roaming/Thunderbird/profiles.ini", "[General]\r\nStartWithLastProfile=1\r\n\r\n[Profile0]\r\nName=default\r\nIsRelative=1\r\nPath=Profiles/r0b0t5ec.default\r\nDefault=1\r\n", L(2015, 3, 31, 10))

# ================================================================== Firefox
G = "https://www.google.com/search?q="
fdir = tempfile.mkdtemp()
visits = [
    (L(2015, 4, 15, 2, 50), G + "fsociety", "fsociety - Google Search"),
    (L(2015, 4, 15, 2, 53), G + "terry+colby+e+corp+cto", "terry colby e corp cto - Google Search"),
    (L(2015, 4, 15, 2, 58), G + "washington+township+e+corp+leak+lawsuit", "washington township e corp leak lawsuit - Google Search"),
    (L(2015, 4, 20, 22, 12), "https://www.e-corp-usa.com/investors/annual-report-2014", "Investor Relations | E Corp"),
    (L(2015, 4, 22, 21, 30), G + "steel+mountain+secure+storage+new+york", "steel mountain secure storage new york - Google Search"),
    (L(2015, 4, 22, 21, 38), "https://www.steelmountain-storage.com/facilities/sm-ny1", "SM-NY1 Manhattan | Steel Mountain"),
    (L(2015, 4, 22, 21, 40), "https://www.steelmountain-storage.com/media/SteelMountain_brochure.pdf", "SteelMountain_brochure.pdf"),
    (L(2015, 4, 23, 0, 5), G + "raspberry+pi+2+hvac+thermostat+controller+bacnet", "raspberry pi 2 hvac thermostat controller bacnet - Google Search"),
    (L(2015, 4, 25, 20, 2), G + "sam+sepiol", "sam sepiol - Google Search"),
    (L(2015, 4, 25, 20, 10), "https://www.steelmountain-storage.com/tours/request", "Request a tour | Steel Mountain"),
    (L(2015, 4, 25, 20, 14), "https://www.steelmountain-storage.com/tours/confirmation?ref=T-0428-117", "Tour confirmed - Tue Apr 28, 2:00 PM | Steel Mountain"),
    (L(2015, 4, 26, 21, 4), "https://downloads.raspberrypi.org/raspbian/images/raspbian-2015-02-17/2015-02-16-raspbian-wheezy.zip", "2015-02-16-raspbian-wheezy.zip"),
    (L(2015, 4, 26, 21, 19), "http://sourceforge.net/projects/win32diskimager/files/Archive/Win32DiskImager-0.9.5-binary.zip/download", "Win32 Disk Imager download | SourceForge.net"),
    (L(2015, 5, 3, 1, 2), G + "tyrell+wellick", "tyrell wellick - Google Search"),
    (L(2015, 5, 10, 2, 40), "http://www.nbcnewyork.com/news/local/e-corp-cyberattack", "E Corp hit by massive cyberattack | NBC New York"),
    (L(2015, 5, 10, 22, 35), G + "how+to+clear+powershell+history+windows+8.1", "how to clear powershell history windows 8.1 - Google Search"),
    (L(2015, 5, 11, 23, 5), G + "fbi+raid+coney+island", "fbi raid coney island - Google Search"),
]
bms = [(L(2015, 4, 22, 21, 39), "https://www.steelmountain-storage.com/facilities/sm-ny1", "Steel Mountain SM-NY1", 3),
       (L(2015, 4, 20, 22, 13), "https://www.e-corp-usa.com/investors/annual-report-2014", "E Corp IR", 3),
       (L(2015, 4, 1, 21, 0), "https://www.raspberrypi.org/forums/", "RPi forums", 2)]
downloads = [(L(2015, 4, 22, 21, 40, 2), "https://www.steelmountain-storage.com/media/SteelMountain_brochure.pdf", f"C:\\Users\\{USER}\\Downloads\\SteelMountain_brochure.pdf", len(brochure)),
             (L(2015, 4, 20, 22, 14, 3), "https://www.e-corp-usa.com/investors/annual-report-2014.pdf", f"C:\\Users\\{USER}\\Downloads\\ecorp_annual_report_2014.pdf", len(annual)),
             (L(2015, 4, 26, 21, 20, 2), "http://sourceforge.net/projects/win32diskimager/files/Archive/Win32DiskImager-0.9.5-binary.zip/download", f"C:\\Users\\{USER}\\Downloads\\Win32DiskImager-0.9.5-binary.zip", 7_331_201)]
firefox_places(os.path.join(fdir, "places.sqlite"), visits, bms, downloads)
firefox_aux(fdir, [(L(2015, 4, 25, 20, 14), ".steelmountain-storage.com", "visitor_ref", "T-0428-117"),
                   (L(2015, 4, 20, 22, 12), ".e-corp-usa.com", "ir_session", "a91f0e2b"),
                   (L(2015, 5, 3, 1, 2), ".google.com", "NID", "67=fs0c-5e1f")],
            [(L(2015, 4, 25, 20, 12), "firstname", "Sam", 1), (L(2015, 4, 25, 20, 12), "lastname", "Sepiol", 1),
             (L(2015, 4, 25, 20, 12), "company", "Sepiol Holdings LLC", 1), (L(2015, 4, 25, 20, 13), "email", "sam.sepiol@cypherbox.net", 2),
             (L(2015, 4, 25, 20, 13), "phone", "+1-646-555-0199", 1), (L(2015, 4, 25, 20, 13), "tour_date", "04/28/2015", 1)])
for f in ("places.sqlite", "cookies.sqlite", "formhistory.sqlite"):
    add(f"{FF}/{f}", open(os.path.join(fdir, f), "rb").read(), L(2015, 3, 31, 9), L(2015, 5, 11, 23, 5, 30))

tdir = tempfile.mkdtemp()
onion = lambda s: f"http://{s}.onion"
FSOC = onion("fs0c13tyx7q2kvbn")
tvisits = [
    (L(2015, 4, 1, 21, 5), FSOC + "/", "fsociety"),
    (L(2015, 4, 17, 21, 50), FSOC + "/irc", "fsociety - how to reach us"),
    (L(2015, 5, 4, 3, 0), onion("d4rkarmy5h0p3w2a") + "/contact", "[ contact ]"),
    (L(2015, 5, 9, 22, 0), FSOC + "/broadcast", "fsociety - broadcast"),
    (L(2015, 5, 9, 23, 58), FSOC + "/broadcast/status", "fsociety - LIVE"),
]
firefox_places(os.path.join(tdir, "places.sqlite"), tvisits, [], [])
add(f"{TOR}/places.sqlite", open(os.path.join(tdir, "places.sqlite"), "rb").read(), L(2015, 4, 1, 21, 2), L(2015, 5, 9, 23, 58, 10))

# ================================================================== LNK (real MS-SHLLINK, scrubbed by fix_lnk.py)
RECENT = f"{H}/AppData/Roaming/Microsoft/Windows/Recent"
for name, when in [("cs30_incident_notes_ORIG.txt.lnk", L(2015, 4, 15, 2, 29, 10)), ("STLMTN (E).lnk", L(2015, 4, 27, 23, 2, 52)),
                   ("fuxsocy_cfg.exe.lnk", L(2015, 5, 10, 22, 12, 30)), ("keys.7z.lnk", L(2015, 5, 9, 21, 7, 33)),
                   ("eps1.4_3xpl0its.wmv.lnk", L(2015, 4, 28, 22, 11, 3))]:
    add(f"{RECENT}/{name}", open(os.path.join(BUILD, "lnk_fixed", name), "rb").read(), when)

# hidden, base64 note (FAT hidden attribute)
secret = "\n".join(["cover: Sam Sepiol / Sepiol Holdings LLC / sam.sepiol@cypherbox.net (Steel Mountain tour T-0428-117)",
                    "keys.7z -> the big wheel you can see from the arcade door. CamelCase, no spaces, then the year it first turned.",
                    "if they take the box: say nothing, call D.", ""])
add(f"{H}/AppData/Local/Temp/~s3p10l.tmp", base64.b64encode(secret.encode()).decode(), L(2015, 4, 25, 20, 30), L(2015, 5, 9, 21, 9, 2))
HIDDEN = {f"{H}/AppData/Local/Temp/~s3p10l.tmp"}

# ================================================================== build image
img = Fat32Image(512, "FSOCIETY", volume_id=0x05092015)
for path, data, times, deleted in ENTRIES:
    img.mkdir("/".join(path.split("/")[:-1]), times)
    img.add_file(path, data, times, deleted=deleted, attr=0x22 if path in HIDDEN else None)
info = img.write(OUT)
print("image:", OUT, info, "entries:", len(ENTRIES))
json.dump([{"path": p, "size": len(d), "deleted": dl_, "c": t[0].isoformat(), "m": t[1].isoformat()} for p, d, t, dl_ in ENTRIES],
          open(os.path.join(BUILD, "manifest.json"), "w"), indent=1)

