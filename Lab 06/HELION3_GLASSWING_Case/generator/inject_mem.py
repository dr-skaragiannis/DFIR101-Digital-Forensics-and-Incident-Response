"""Plant fictional scenario artifacts into zeroed private pages of chosen processes.

Usage: inject_mem.py <src.img> <dst.img> <build_dir>
Reads windows.vadinfo / windows.memmap CSV exports (vad<pid>.csv, mm<pid>.csv) from build_dir.
"""
import csv, shutil, sys

SRC, DST, BUILD = sys.argv[1:4]
PAGE = 0x1000

PAYLOADS = {
    944: [  # PluckSvr.exe -> trojanised updater hosting the GLASSWING implant
        b"[GLASSWING/2.3 :: implant config :: build 2031.02.27-kn]\r\n"
        b"operator      = KIRA (nullsector)\r\n"
        b"c2_primary    = wss://relay.nullsector.cyb:8443/gw\r\n"
        b"c2_fallback   = http://update.pluck-cdn.cyb/glasswing/beacon\r\n"
        b"beacon_jitter = 300s/40%\r\n"
        b"target_tag    = HELION3-U2-HMI07\r\n"
        b"mode          = SPOOF_DISPLAY+REPLAY_NOMINAL\r\n"
        b"arm_time      = 03:00 local (maintenance window)\r\n"
        b"kill_date     = 2031-03-15T00:00Z\r\n"
        b"dropper       = E:\\pluck_update_2031.exe\r\n"
        b"src_media     = USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\\4C530001231114117432&0\r\n"
        b"staged_by     = mvoss@VOSS-DECK\r\n"
        b"exfil_key     = 9f3c-ROOK-NEON-77a1\r\n"
        b"[/GLASSWING]\r\n",
        "GLASSWING:: replay buffer loaded (Unit2 nominal telemetry, 600s loop) - operator display frozen".encode("utf-16-le"),
        b"GLASSWING::log 03:00:04 armed | 03:11:52 replay active | 03:12:07 HMI07 display != field | 03:12:09 UNIT2 TRIP observed | 03:12:30 self-delete scheduled\r\n",
        b"PluckUpdater/4.1 (GLASSWING) staged from removable media E: -- user=Sarah host=HELION-HMI-07\r\n",
    ],
    2392: [  # iexplore.exe -> beacon / download traces
        b"http://update.pluck-cdn.cyb/glasswing/beacon?id=HMI07&ver=2.3&st=armed",
        "http://update.pluck-cdn.cyb/pluck/4.1/PluckUpdater_4.1.exe".encode("utf-16-le"),
        b"Host: relay.nullsector.cyb\r\nUser-Agent: PluckUpdater/4.1\r\nX-GW-Op: KIRA\r\n",
    ],
}


def load(pid):
    vads = []
    for r in csv.DictReader(open(f"{BUILD}/vad{pid}.csv")):
        if r["PrivateMemory"] == "1" and r["Protection"] == "PAGE_READWRITE":
            vads.append((int(r["Start VPN"], 16), int(r["End VPN"], 16)))
    pages = []
    for r in csv.DictReader(open(f"{BUILD}/mm{pid}.csv")):
        va, pa, size = int(r["Virtual"], 16), int(r["Physical"], 16), int(r["Size"], 16)
        if size == PAGE and any(s <= va <= e for s, e in vads):
            pages.append((va, pa))
    return pages


shutil.copyfile(SRC, DST)
used = set()
with open(DST, "r+b") as f:
    for pid, blobs in PAYLOADS.items():
        pages = [(va, pa) for va, pa in load(pid) if pa not in used]
        for blob in blobs:
            need = len(blob) + 0x80
            for i, (va, pa) in enumerate(pages):
                f.seek(pa)
                data = f.read(PAGE)
                pos = data.find(bytes(need), 0x40)
                if pos < 0:
                    continue
                off = (pos + 0x3F) & ~0xF
                f.seek(pa + off)
                f.write(blob)
                used.add(pa)
                pages.pop(i)
                print(f"pid {pid}: wrote {len(blob):4d} bytes va={va + off:#x} pa={pa + off:#x}")
                break
            else:
                print(f"pid {pid}: NO ROOM for blob of {len(blob)}")
