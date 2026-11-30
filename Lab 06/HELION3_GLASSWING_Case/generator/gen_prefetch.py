"""Generate VOSS-DECK prefetch files."""
import datetime as dt, os, sys
import prefetch
from story import *

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
VC = "\\VOLUME{01d6c2a1e7b3f000-1a3c5e7f}"            # C: (system SSD)
VE = "\\VOLUME{01dee0c4a1b2c000-7a1c2031}"            # E: NEONDROP (SanDisk)
C = (VC, L(2030, 11, 2, 14, 0), 0x1A3C5E7F, ["\\WINDOWS", "\\WINDOWS\\SYSTEM32", f"\\USERS\\{USER.upper()}", f"\\USERS\\{USER.upper()}\\DOWNLOADS"])
E = (VE, L(2031, 3, 12, 21, 49, 30), 0x7A1C2031, ["\\"])
SYS = ["\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\WINDOWS\\SYSTEM32\\KERNEL32.DLL", "\\WINDOWS\\SYSTEM32\\KERNELBASE.DLL",
       "\\WINDOWS\\SYSTEM32\\LOCALE.NLS", "\\WINDOWS\\SYSTEM32\\USER32.DLL", "\\WINDOWS\\SYSTEM32\\WS2_32.DLL"]


def n(minutes_before, base):
    return [base - dt.timedelta(minutes=m) for m in minutes_before]


ENTRIES = [
    # exe, run times, count, volumes, files (vol index, path)
    ("PLUCK_UPDATE_2031.EXE", [L(2031, 3, 12, 22, 3, 55)], 1, [E, C],
     [(0, "\\PLUCK_UPDATE_2031.EXE")] + [(1, p) for p in SYS] + [(1, "\\WINDOWS\\SYSTEM32\\DRIVERS\\ETC\\HOSTS"), (1, "\\WINDOWS\\SYSTEM32\\WINHTTP.DLL")]),
    ("POWERSHELL.EXE", [L(2031, 3, 14, 10, 19, 20), L(2031, 3, 12, 21, 48, 2), L(2031, 3, 12, 21, 31, 0), L(2031, 3, 1, 12, 15),
                        L(2031, 2, 18, 22, 50), L(2031, 2, 10, 0, 20), L(2031, 1, 9, 8, 10), L(2030, 12, 5, 19, 0)], 9, [C],
     [(0, "\\WINDOWS\\SYSTEM32\\WINDOWSPOWERSHELL\\V1.0\\POWERSHELL.EXE")] + [(0, p) for p in SYS] +
     [(0, f"\\USERS\\{USER.upper()}\\DOWNLOADS\\PLUCK_UPDATE_2031\\PLUCK_UPDATE_2031.EXE"),
      (0, f"\\USERS\\{USER.upper()}\\DOWNLOADS\\PLUCK_UPDATE_2031\\README_K.TXT"),
      (0, f"\\USERS\\{USER.upper()}\\APPDATA\\ROAMING\\MICROSOFT\\WINDOWS\\POWERSHELL\\PSREADLINE\\CONSOLEHOST_HISTORY.TXT")]),
    ("WEVTUTIL.EXE", [L(2031, 3, 14, 10, 19, 51), L(2031, 3, 14, 10, 19, 49)], 2, [C],
     [(0, "\\WINDOWS\\SYSTEM32\\WEVTUTIL.EXE")] + [(0, p) for p in SYS] + [(0, "\\WINDOWS\\SYSTEM32\\WEVTAPI.DLL"),
      (0, "\\WINDOWS\\SYSTEM32\\WINEVT\\LOGS\\SECURITY.EVTX"), (0, "\\WINDOWS\\SYSTEM32\\WINEVT\\LOGS\\WINDOWS POWERSHELL.EVTX")]),
    ("CCLEANER64.EXE", [L(2031, 3, 14, 10, 22, 7)], 1, [C],
     [(0, "\\PROGRAM FILES\\CCLEANER\\CCLEANER64.EXE")] + [(0, p) for p in SYS] + [(0, f"\\USERS\\{USER.upper()}\\APPDATA\\ROAMING\\MOZILLA\\FIREFOX\\PROFILES\\K7V2NEON.DEFAULT-RELEASE\\PLACES.SQLITE")]),
    ("MSTSC.EXE", [L(2031, 3, 10, 17, 58, 30), L(2031, 2, 20, 9, 12, 0)] + n([60 * 24 * k for k in range(1, 5)], L(2031, 2, 20, 9, 0)), 6, [C],
     [(0, "\\WINDOWS\\SYSTEM32\\MSTSC.EXE")] + [(0, p) for p in SYS] + [(0, "\\WINDOWS\\SYSTEM32\\MSTSCAX.DLL"),
      (0, f"\\USERS\\{USER.upper()}\\DOCUMENTS\\DEFAULT.RDP")]),
    ("NEONCHAT.EXE", [L(2031, 3, 14, 3, 44, 18), L(2031, 3, 14, 3, 1, 0), L(2031, 3, 13, 22, 44), L(2031, 3, 12, 21, 25),
                      L(2031, 3, 8, 21, 40), L(2031, 3, 6, 22, 35), L(2031, 3, 1, 12, 0), L(2031, 2, 10, 0, 41)], 58, [C],
     [(0, f"\\USERS\\{USER.upper()}\\APPDATA\\LOCAL\\NEONCHAT\\NEONCHAT.EXE")] + [(0, p) for p in SYS] +
     [(0, f"\\USERS\\{USER.upper()}\\APPDATA\\ROAMING\\NEONCHAT\\NEONCHAT.DB")]),
    ("FIREFOX.EXE", [L(2031, 3, 13, 23, 59, 2), L(2031, 2, 22, 0, 10), L(2031, 2, 9, 21, 50), L(2031, 2, 5, 23, 12)], 37, [C],
     [(0, f"\\USERS\\{USER.upper()}\\DESKTOP\\TOR BROWSER\\BROWSER\\FIREFOX.EXE")] + [(0, p) for p in SYS] +
     [(0, f"\\USERS\\{USER.upper()}\\DESKTOP\\TOR BROWSER\\BROWSER\\TORBROWSER\\DATA\\BROWSER\\PROFILE.DEFAULT\\PLACES.SQLITE")]),
]

made = []
for exe, runs, count, vols, files in ENTRIES:
    data, h = prefetch.build(exe, runs, count, vols, files)
    name = f"{exe}-{h:08X}.pf"
    open(os.path.join(OUT, name), "wb").write(data)
    made.append((name, max(runs)))
    p = prefetch.parse(data)
    print(name, len(data), p["count"], p["runs"][0], p["vols"], p["files"][0])
import json
json.dump([(n, t.isoformat()) for n, t in made], open(os.path.join(OUT, "index.json"), "w"))
