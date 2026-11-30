"""Scrub host-specific data from LNK files and stamp scenario values (MS-SHLLINK)."""
import os, socket, struct, sys, uuid, datetime

SRC, DST = sys.argv[1], sys.argv[2]
os.makedirs(DST, exist_ok=True)
HOST = socket.gethostname().upper().encode()
FAKE_MAC = bytes.fromhex("b8ac6f509509")         # FSOC-ARCADE-02 NIC (fictional)
FAKE_SERIAL = 0x05092015
TIMES = {  # name -> (target ctime, atime, mtime) UTC, target size
    "cs30_incident_notes_ORIG.txt.lnk": (datetime.datetime(2015, 4, 15, 6, 12), datetime.datetime(2015, 4, 15, 6, 29, 10), datetime.datetime(2015, 4, 15, 6, 29, 10), 512),
    "STLMTN (E).lnk": (datetime.datetime(2015, 4, 27, 1, 14, 10), datetime.datetime(2015, 4, 28, 3, 2, 52), datetime.datetime(2015, 4, 28, 3, 1, 40), 0),
    "fuxsocy_cfg.exe.lnk": (datetime.datetime(2015, 5, 8, 4, 20, 2), datetime.datetime(2015, 5, 11, 2, 12, 30), datetime.datetime(2015, 5, 8, 4, 20, 2), 61_440),
    "keys.7z.lnk": (datetime.datetime(2015, 5, 10, 1, 7, 33), datetime.datetime(2015, 5, 10, 1, 7, 33), datetime.datetime(2015, 5, 10, 1, 7, 33), 1_118),
    "eps1.4_3xpl0its.wmv.lnk": (datetime.datetime(2015, 4, 29, 2, 11, 3), datetime.datetime(2015, 4, 29, 2, 11, 3), datetime.datetime(2015, 4, 29, 2, 11, 3), 60_000),
}
ft = lambda d: int((d - datetime.datetime(1601, 1, 1)).total_seconds() * 10_000_000)

for name in os.listdir(SRC):
    b = bytearray(open(os.path.join(SRC, name), "rb").read())
    assert b[:4] == b"\x4c\0\0\0"
    flags = struct.unpack_from("<I", b, 0x14)[0]
    c, a, m, size = TIMES[name]
    struct.pack_into("<QQQI", b, 0x1C, ft(c), ft(a), ft(m), size)
    off = 0x4C
    if flags & 0x1:                                   # HasLinkTargetIDList
        off += 2 + struct.unpack_from("<H", b, off)[0]
    if flags & 0x2:                                   # HasLinkInfo -> patch VolumeID serial
        li_flags = struct.unpack_from("<I", b, off + 8)[0]
        vol_off = struct.unpack_from("<I", b, off + 12)[0]
        if li_flags & 1 and vol_off:
            struct.pack_into("<I", b, off + vol_off + 8, FAKE_SERIAL)
    # TrackerDataBlock (0xA0000003): machine id + droid GUIDs (contain MAC)
    i = b.find(struct.pack("<I", 0xA0000003))
    if i > 0:
        blk = i - 4
        mid = blk + 16
        b[mid:mid + 16] = b"fsoc-arcade-02".ljust(16, b"\0")
        for g in range(4):
            go = mid + 16 + g * 16
            if g % 2 == 1:                            # droid file ids: version-1 GUIDs -> replace node (MAC)
                b[go + 10:go + 16] = FAKE_MAC
    assert HOST not in bytes(b).upper(), name
    open(os.path.join(DST, name), "wb").write(bytes(b))
    print("fixed", name, len(b))


