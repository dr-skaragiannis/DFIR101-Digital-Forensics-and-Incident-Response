"""Windows 10 prefetch (SCCA v30) writer, MAM/Xpress-Huffman compressed via ntdll like the OS does."""
import ctypes, datetime, struct

ntdll = ctypes.WinDLL("ntdll")
FMT_XPRESS_HUFF = 4


def _ft(dt):
    return int((dt - datetime.datetime(1601, 1, 1)).total_seconds() * 10_000_000)


def vista_hash(path):
    h = 314159
    for b in path.upper().encode("utf-16-le"):
        h = (h * 37 + b) & 0xFFFFFFFF
    return h


def _compress(raw):
    ws_c, ws_f = ctypes.c_ulong(), ctypes.c_ulong()
    st = ntdll.RtlGetCompressionWorkSpaceSize(FMT_XPRESS_HUFF, ctypes.byref(ws_c), ctypes.byref(ws_f))
    assert st == 0, hex(st)
    ws = ctypes.create_string_buffer(ws_c.value)
    out = ctypes.create_string_buffer(len(raw) + 4096)
    final = ctypes.c_ulong()
    st = ntdll.RtlCompressBuffer(FMT_XPRESS_HUFF, raw, len(raw), out, len(out), 4096, ctypes.byref(final), ws)
    assert st == 0, hex(st & 0xFFFFFFFF)
    return out.raw[:final.value]


def decompress(data):
    assert data[:3] == b"MAM"
    size = struct.unpack_from("<I", data, 4)[0]
    out = ctypes.create_string_buffer(size)
    ws_c, ws_f = ctypes.c_ulong(), ctypes.c_ulong()
    ntdll.RtlGetCompressionWorkSpaceSize(FMT_XPRESS_HUFF, ctypes.byref(ws_c), ctypes.byref(ws_f))
    ws = ctypes.create_string_buffer(ws_f.value)
    final = ctypes.c_ulong()
    st = ntdll.RtlDecompressBufferEx(FMT_XPRESS_HUFF, out, size, data[8:], len(data) - 8, ctypes.byref(final), ws)
    assert st == 0, hex(st & 0xFFFFFFFF)
    return out.raw[:final.value]


def build(exe, run_times, run_count, volumes, files):
    """volumes: list of (device_path, created_dt, serial, [dir strings]).
    files: list of (volume_index, path_without_volume) loaded by the process."""
    FI_SIZE = 220
    metrics_off = 84 + FI_SIZE
    metrics = bytearray()
    names = bytearray()
    for i, (vi, p) in enumerate(files):
        full = volumes[vi][0] + p
        off = len(names)
        names += full.upper().encode("utf-16-le") + b"\0\0"
        metrics += struct.pack("<IIIIIIQ", i, 1, 1, off, len(full), 0x0202 if i else 0x0200, (0x0001 << 48) | (0x1000 + i))
    trace_off = metrics_off + len(metrics)
    traces = b"".join(struct.pack("<IBBH", 1, 3, 0, 1) for _ in files)
    names_off = trace_off + len(traces)
    vol_off = names_off + len(names)
    vol_off += (-vol_off) % 8
    vol_hdr = bytearray()
    vol_data = bytearray()
    VE = 96
    base = len(volumes) * VE
    for dev, created, serial, dirs in volumes:
        dev_off = base + len(vol_data)
        vol_data += dev.encode("utf-16-le") + b"\0\0"
        dir_off = base + len(vol_data)
        for d in dirs:
            vol_data += struct.pack("<H", len(d)) + d.upper().encode("utf-16-le") + b"\0\0"
        e = bytearray(VE)
        struct.pack_into("<IIQIIIII", e, 0, dev_off, len(dev), _ft(created), serial, 0, 0, dir_off, len(dirs))
        vol_hdr += e
    vol_blob = vol_hdr + vol_data
    total = vol_off + len(vol_blob)

    hdr = bytearray(84)
    struct.pack_into("<I4sI", hdr, 0, 30, b"SCCA", 17)
    struct.pack_into("<I", hdr, 12, total)
    hdr[16:16 + 60] = exe.upper().encode("utf-16-le")[:58].ljust(60, b"\0")
    dev_path = volumes[files[0][0]][0] + files[0][1]
    struct.pack_into("<II", hdr, 76, vista_hash(dev_path), 0)

    fi = bytearray(FI_SIZE)
    struct.pack_into("<IIIIIIIII", fi, 0, metrics_off, len(files), trace_off, len(files), names_off, len(names), vol_off, len(volumes), len(vol_blob))
    times = sorted(run_times, reverse=True)[:8]
    for i, t in enumerate(times):
        struct.pack_into("<Q", fi, 44 + 8 * i, _ft(t))
    struct.pack_into("<I", fi, 124, run_count)

    raw = bytearray(hdr + fi + metrics + traces + names)
    raw += b"\0" * (vol_off - len(raw))
    raw += vol_blob
    comp = _compress(bytes(raw))
    return b"MAM\x04" + struct.pack("<I", len(raw)) + comp, vista_hash(dev_path)


def parse(data):
    raw = decompress(data) if data[:3] == b"MAM" else data
    ver, sig = struct.unpack_from("<I4s", raw, 0)
    exe = raw[16:76].decode("utf-16-le").rstrip("\0")
    fi = 84
    mo, mc, to, tc, no, ns, vo, vc, vs = struct.unpack_from("<IIIIIIIII", raw, fi)
    runs = [struct.unpack_from("<Q", raw, fi + 44 + 8 * i)[0] for i in range(8)]
    runs = [datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=r // 10) for r in runs if r]
    count = struct.unpack_from("<I", raw, fi + 124)[0]
    files = raw[no:no + ns].decode("utf-16-le").split("\0")[:mc]
    vols = []
    for i in range(vc):
        e = vo + 96 * i
        doff, dlen, ct, ser = struct.unpack_from("<IIQI", raw, e)
        vols.append((raw[vo + doff:vo + doff + 2 * dlen].decode("utf-16-le"), hex(ser)))
    return {"ver": ver, "sig": sig, "exe": exe, "runs": runs, "count": count, "files": files, "vols": vols}
