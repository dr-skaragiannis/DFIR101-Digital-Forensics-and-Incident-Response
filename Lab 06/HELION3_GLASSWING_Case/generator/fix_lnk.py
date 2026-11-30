"""Scrub host-specific data from LNK files and stamp scenario values (MS-SHLLINK)."""
import os, socket, struct, sys, uuid, datetime

SRC, DST = sys.argv[1], sys.argv[2]
os.makedirs(DST, exist_ok=True)
HOST = socket.gethostname().upper().encode()
FAKE_MAC = bytes.fromhex("3c7c3fa1b2c4")         # VOSS-DECK NIC (fictional)
FAKE_SERIAL = 0x7A1C2031
TIMES = {  # name -> (target ctime, atime, mtime) UTC, target size
    "RCS_pumps_rev14.pdf.lnk": (datetime.datetime(2031, 2, 14, 9, 0), datetime.datetime(2031, 3, 10, 17, 4, 11), datetime.datetime(2031, 2, 14, 9, 0), 418_220),
    "pluck_update_2031.exe.lnk": (datetime.datetime(2031, 3, 12, 20, 49, 30), datetime.datetime(2031, 3, 12, 21, 3, 55), datetime.datetime(2031, 2, 27, 22, 58, 2), 48_309),
    "kira_instructions.txt.lnk": (datetime.datetime(2031, 2, 28, 22, 10, 2), datetime.datetime(2031, 3, 12, 20, 31, 40), datetime.datetime(2031, 3, 12, 20, 31, 40), 638),
    "NEONDROP (E).lnk": (datetime.datetime(2031, 3, 12, 20, 47, 3), datetime.datetime(2031, 3, 13, 20, 58, 40), datetime.datetime(2031, 3, 12, 20, 49, 30), 0),
    "payload_notes.md.lnk": (datetime.datetime(2031, 3, 12, 21, 31, 4), datetime.datetime(2031, 3, 12, 21, 31, 4), datetime.datetime(2031, 3, 12, 21, 31, 4), 398),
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
            struct.pack_into("<I", b, off + vol_off + 8, 0x7A1C2031 if name.startswith(("pluck", "NEONDROP")) else 0x1A3C5E7F)
    # TrackerDataBlock (0xA0000003): machine id + droid GUIDs (contain MAC)
    i = b.find(struct.pack("<I", 0xA0000003))
    if i > 0:
        blk = i - 4
        mid = blk + 16
        b[mid:mid + 16] = b"voss-deck".ljust(16, b"\0")
        for g in range(4):
            go = mid + 16 + g * 16
            if g % 2 == 1:                            # droid file ids: version-1 GUIDs -> replace node (MAC)
                b[go + 10:go + 16] = FAKE_MAC
    assert HOST not in bytes(b).upper(), name
    open(os.path.join(DST, name), "wb").write(bytes(b))
    print("fixed", name, len(b))
