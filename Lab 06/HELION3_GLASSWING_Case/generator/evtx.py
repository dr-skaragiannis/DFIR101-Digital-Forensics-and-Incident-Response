"""Minimal EVTX writer mirroring the layout Windows produces (template instances, conditional
substitutions, EventData as an embedded BinXML value). Validated with Get-WinEvent and python-evtx."""
import datetime, hashlib, struct, uuid, zlib

CHUNK = 0x10000
EDATA_TAIL = b""
EVENT_DEP = 14
ED_REUSE = True
CHUNK_FLAG = 0
T_NULL, T_STR, T_U8, T_U16, T_U32, T_U64, T_GUID, T_FT, T_SID, T_HEX64, T_BXML = 0x00, 0x01, 0x04, 0x06, 0x08, 0x0A, 0x0F, 0x11, 0x13, 0x15, 0x21


def _ft(dt):
    return int((dt - datetime.datetime(1601, 1, 1)).total_seconds() * 10_000_000)


def _hash(s):
    h = 0
    for ch in s:
        h = (h * 65599 + ord(ch)) & 0xFFFFFFFF
    return h & 0xFFFF


def _name(s):
    return struct.pack("<IHH", 0, _hash(s), len(s)) + s.encode("utf-16-le") + b"\0\0"


def _sid(s):
    p = s.split("-")
    subs = [int(x) for x in p[3:]]
    return struct.pack("<BB", int(p[1]), len(subs)) + int(p[2]).to_bytes(6, "big") + b"".join(struct.pack("<I", x) for x in subs)


def _lit(s):
    return b"\x05\x01" + struct.pack("<H", len(s)) + s.encode("utf-16-le")


def _sub(i, t):
    return b"\x0e" + struct.pack("<HB", i, t)


def _elem(start, name, attrs, kids, value, dep=0xFFFF):
    """attrs: list of (name, encoded_value_bytes); value: encoded bytes or None; kids: list of tuples for _elem."""
    if dep == 0xFFFF and value is not None and value[:1] == b"\x0e":
        dep = struct.unpack_from("<H", value, 1)[0]
    out = bytearray(bytes([0x41 if attrs else 0x01]) + struct.pack("<H", dep) + b"\0\0\0\0")
    out += struct.pack("<I", start + len(out) + 4) + _name(name)
    if attrs:
        at = len(out)
        out += b"\0\0\0\0"
        a0 = len(out)
        for i, (an, av) in enumerate(attrs):
            out += bytes([0x46 if i < len(attrs) - 1 else 0x06])
            out += struct.pack("<I", start + len(out) + 4) + _name(an) + av
        struct.pack_into("<I", out, at, len(out) - a0)
    if not kids and value is None:
        out += b"\x03"
    else:
        out += b"\x02"
        for k in kids:
            out += _elem(start + len(out), *k)
        if value is not None:
            out += value
        out += b"\x04"
    struct.pack_into("<I", out, 3, len(out) - 7)
    return bytes(out)


# substitution indices (same order Windows uses)
LEVEL, OPCODE, TASK, EVID, QUAL, KEYW, STIME, ACT, PID, TID, RECID, VER, USER, RELACT, EDATA = range(15)


def _template_tree(provider, guid, channel, computer):
    prov_attrs = [("Name", _lit(provider))] + ([("Guid", _lit(guid))] if guid else [])
    system = ("System", [], [
        ("Provider", prov_attrs, [], None),
        ("EventID", [("Qualifiers", _sub(QUAL, T_U16))], [], _sub(EVID, T_U16)),
        ("Version", [], [], _sub(VER, T_U8)),
        ("Level", [], [], _sub(LEVEL, T_U8)),
        ("Task", [], [], _sub(TASK, T_U16)),
        ("Opcode", [], [], _sub(OPCODE, T_U8)),
        ("Keywords", [], [], _sub(KEYW, T_HEX64)),
        ("TimeCreated", [("SystemTime", _sub(STIME, T_FT))], [], None),
        ("EventRecordID", [], [], _sub(RECID, T_U64)),
        ("Correlation", [("ActivityID", _sub(ACT, T_GUID)), ("RelatedActivityID", _sub(RELACT, T_GUID))], [], None),
        ("Execution", [("ProcessID", _sub(PID, T_U32)), ("ThreadID", _sub(TID, T_U32))], [], None),
        ("Channel", [], [], _lit(channel)),
        ("Computer", [], [], _lit(computer)),
        ("Security", [("UserID", _sub(USER, T_SID))], [], None),
    ], None)
    return ("Event", [("xmlns", _lit("http://schemas.microsoft.com/win/2004/08/events/event"))], [system], _sub(EDATA, T_BXML), EVENT_DEP)


def _template_def(start, guid16, tree):
    body = b"\x0f\x01\x01\x00" + _elem(start + 24 + 4, *tree) + b"\x00"
    return struct.pack("<I", 0) + guid16 + struct.pack("<I", len(body)) + body


def _eventdata(start, data, cache):
    """EventData as an embedded template instance (fragment + template def + string values)."""
    kids = [("Data", [("Name", _lit(k))] if k else [], [], _sub(i, T_STR)) for i, (k, _) in enumerate(data)]
    tree = ("EventData", [], kids, None)
    guid16 = hashlib.md5(repr(("EventData", [k for k, _ in data])).encode()).digest()
    tid = struct.unpack("<I", guid16[:4])[0]
    key = ("ED", tuple(k for k, _ in data))
    if ED_REUSE and key in cache:
        out = b"\x0f\x01\x01\x00" + b"\x0c\x01" + struct.pack("<II", tid, cache[key])
    else:
        def_off = start + 4 + 10
        cache[key] = def_off
        out = b"\x0f\x01\x01\x00" + b"\x0c\x01" + struct.pack("<II", tid, def_off) + _template_def(def_off, guid16, tree)
    vals = [str(v).encode("utf-16-le") for _, v in data]
    out += struct.pack("<I", len(vals)) + b"".join(struct.pack("<HBB", len(v), T_STR, 0) for v in vals) + b"".join(vals)
    return out


def _values(values_start, rec_id, when, ev, cache):
    """Return encoded substitution array; values_start = chunk offset where the array begins."""
    fixed = [
        (T_U8, struct.pack("<B", ev.get("level", 4))), (T_U8, struct.pack("<B", ev.get("opcode", 0))),
        (T_U16, struct.pack("<H", ev.get("task", 0))), (T_U16, struct.pack("<H", ev["id"])),
        (T_U16, struct.pack("<H", ev["qualifiers"])) if ev.get("qualifiers") is not None else (T_NULL, b""),
        (T_HEX64, struct.pack("<Q", int(ev.get("keywords", "0x80000000000000"), 16))),
        (T_FT, struct.pack("<Q", _ft(when))), (T_NULL, b""),
        (T_U32, struct.pack("<I", ev.get("pid", 4))), (T_U32, struct.pack("<I", ev.get("tid", 64))),
        (T_U64, struct.pack("<Q", rec_id)), (T_U8, struct.pack("<B", ev.get("version", 0))),
        (T_SID, _sid(ev["user"])) if ev.get("user") else (T_NULL, b""), (T_NULL, b""),
    ]
    n = len(fixed) + 1
    hdr_len = 4 + 4 * n
    ed_start = values_start + hdr_len + sum(len(d) for _, d in fixed)
    ed = _eventdata(ed_start, ev.get("data", []), cache)
    vals = fixed + [(T_BXML, ed)]
    return struct.pack("<I", n) + b"".join(struct.pack("<HBB", len(d), t, 0) for t, d in vals) + b"".join(d for _, d in vals)


def write(path, events, computer="VOSS-DECK"):
    events = sorted(events, key=lambda e: e[0])
    chunks, buf, first, last_off, tmpl, rec_id, edcache = [], bytearray(), 1, 0, {}, 1, {}
    for when, ev in events:
        key = (ev["provider"], ev.get("guid"), ev["channel"])
        guid16 = hashlib.md5(repr(key).encode()).digest()
        tid = struct.unpack("<I", guid16[:4])[0]
        for _ in range(2):
            pos = 0x200 + len(buf)
            inst = pos + 24 + 4
            body = bytearray(b"\x0f\x01\x01\x00")
            if key in tmpl:
                body += b"\x0c\x01" + struct.pack("<II", tid, tmpl[key])
                def_off = tmpl[key]
            else:
                def_off = inst + 10
                body += b"\x0c\x01" + struct.pack("<II", tid, def_off) + _template_def(def_off, guid16, _template_tree(ev["provider"], ev.get("guid"), ev["channel"], computer))
            edc = dict(edcache)
            body += _values(pos + 24 + len(body), rec_id, when, ev, edc)
            body += b"\0" * ((-(24 + len(body) + 4)) % 8)
            size = 24 + len(body) + 4
            if pos + size <= CHUNK:
                break
            chunks.append((buf, first, rec_id - 1, last_off))
            buf, first, tmpl, edcache = bytearray(), rec_id, {}, {}
        tmpl.setdefault(key, def_off)
        edcache = edc
        last_off = 0x200 + len(buf)
        buf += struct.pack("<IIQQ", 0x00002A2A, size, rec_id, _ft(when)) + body + struct.pack("<I", size)
        rec_id += 1
    chunks.append((buf, first, rec_id - 1, last_off))

    hdr = bytearray(4096)
    hdr[0:8] = b"ElfFile\0"
    struct.pack_into("<QQQIHHHH", hdr, 8, 0, len(chunks) - 1, rec_id, 128, 2, 3, 4096, len(chunks))
    struct.pack_into("<I", hdr, 124, zlib.crc32(bytes(hdr[:120])) & 0xFFFFFFFF)
    out = bytearray(hdr)
    for b, f, l, lo in chunks:
        c = bytearray(CHUNK)
        c[0x200:0x200 + len(b)] = b
        free = 0x200 + len(b)
        c[0:8] = b"ElfChnk\0"
        struct.pack_into("<QQQQIII", c, 8, f, l, f, l, 128, lo, free)
        struct.pack_into("<I", c, 52, zlib.crc32(bytes(c[0x200:free])) & 0xFFFFFFFF)
        struct.pack_into("<I", c, 120, CHUNK_FLAG)
        struct.pack_into("<I", c, 124, zlib.crc32(bytes(c[:120]) + bytes(c[128:0x200])) & 0xFFFFFFFF)
        out += c
    open(path, "wb").write(bytes(out))
