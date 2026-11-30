"""Minimal EVTX writer (ElfFile / ElfChnk / BinXML with inline names, no templates).
Records are written as plain BinXML fragments, which Windows (wevtapi), python-evtx and EvtxECmd can read."""
import binascii, datetime as dt, struct

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
CHUNK = 0x10000


def filetime(t):
    return int((t - dt.datetime(1601, 1, 1)).total_seconds() * 10_000_000)


class _Chunk:
    def __init__(self):
        self.buf = bytearray(CHUNK)
        self.pos = 0x200
        self.records = []          # (record_number, offset)
        self.templates = {}        # event shape -> (template id, template definition offset)

    def _name(self, s):
        """Inline name structure placed right after the name-offset field."""
        h = 0
        for ch in s:
            h = (h * 65599 + ord(ch)) & 0xFFFFFFFF
        return struct.pack("<IHH", 0, h & 0xFFFF, len(s)) + s.encode("utf-16-le") + b"\0\0"

    def _value(self, v):
        v = str(v)
        return b"\x05\x01" + struct.pack("<H", len(v)) + v.encode("utf-16-le")

    def _element(self, at, tag, attrs, children, text):
        """Serialise one element starting at chunk offset `at`; returns bytes."""
        has_attr = bool(attrs)
        head_len = 1 + 2 + 4 + 4
        name_off = at + head_len
        out = bytearray()
        name = self._name(tag)
        body = bytearray(name)
        cur = at + head_len + len(name)
        if has_attr:
            cur += 4
            alist = bytearray()
            items = list(attrs.items())
            for i, (k, v) in enumerate(items):
                tok = 0x46 if i < len(items) - 1 else 0x06
                a = bytearray([tok]) + struct.pack("<I", cur + len(alist) + 5)
                a += self._name(k) + self._value(v)
                alist += a
            body += struct.pack("<I", len(alist)) + alist
            cur += len(alist)
        if not children and text is None:
            body += b"\x03"
        else:
            body += b"\x02"
            cur += 1
            if text is not None:
                tv = self._value(text)
                body += tv
                cur += len(tv)
            for ctag, cattrs, cchildren, ctext in children:
                cb = self._element(cur, ctag, cattrs, cchildren, ctext)
                body += cb
                cur += len(cb)
            body += b"\x04"
        if not (not children and text is None):
            pass
        else:
            cur += 1
        size = len(body) + 4                                   # name_off field + rest
        out += bytes([0x41 if has_attr else 0x01]) + struct.pack("<hI", -1, size) + struct.pack("<I", name_off) + body
        return bytes(out)

    def add(self, rec_no, when, root):
        """Record = fragment header + TemplateInstance with a resident (inline) template holding the whole
        event as static BinXML, followed by an empty substitution array (validated with wevtapi / Event Viewer)."""
        start = self.pos
        hdr_len = 24
        frag = b"\x0f\x01\x01\x00"
        ti_at = start + hdr_len + len(frag)
        tdef_at = ti_at + 10
        tid = (rec_no * 2654435761) & 0xFFFFFFFF
        guid = struct.pack("<I", tid) + struct.pack("<HH", rec_no & 0xFFFF, 0x4E17) + bytes.fromhex("8f0509c0de2015ff")
        el = self._element(tdef_at + 0x18 + len(frag), *root)
        tdata = frag + el + b"\x00"
        tdef = struct.pack("<I", 0) + guid + struct.pack("<I", len(tdata)) + tdata
        ti = b"\x0c\x01" + struct.pack("<II", tid, tdef_at)
        binxml = frag + ti + tdef + struct.pack("<I", 0)
        binxml += bytes(-(hdr_len + len(binxml) + 4) % 8)          # records are 8-byte aligned
        size = hdr_len + len(binxml) + 4
        if start + size > CHUNK:
            return False
        rec = struct.pack("<IIQQ", 0x00002A2A, size, rec_no, filetime(when)) + binxml + struct.pack("<I", size)
        self.buf[start:start + size] = rec
        self.records.append((rec_no, start))
        self.pos += size
        return True

    def finalize(self):
        first, last = self.records[0][0], self.records[-1][0]
        b = self.buf
        b[0:8] = b"ElfChnk\0"
        struct.pack_into("<QQQQIII", b, 8, first, last, first, last, 128, self.records[-1][1], self.pos)
        struct.pack_into("<I", b, 52, binascii.crc32(bytes(b[0x200:self.pos])) & 0xFFFFFFFF)
        struct.pack_into("<I", b, 120, 0)
        struct.pack_into("<I", b, 124, binascii.crc32(bytes(b[0:120]) + bytes(b[128:0x200])) & 0xFFFFFFFF)
        return bytes(b)


def event(provider, guid, eid, level, task, opcode, keywords, when, rec_no, channel, computer, data, user_sid=None,
          pid=4, tid=0, version=0, data_kind="EventData"):
    t = when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond:06d}" + "0Z"
    prov = {"Name": provider}
    if guid:
        prov["Guid"] = guid
    system = [
        ("Provider", prov, [], None),
        ("EventID", {}, [], str(eid)),
        ("Version", {}, [], str(version)),
        ("Level", {}, [], str(level)),
        ("Task", {}, [], str(task)),
        ("Opcode", {}, [], str(opcode)),
        ("Keywords", {}, [], keywords),
        ("TimeCreated", {"SystemTime": t}, [], None),
        ("EventRecordID", {}, [], str(rec_no)),
        ("Correlation", {}, [], None),
        ("Execution", {"ProcessID": str(pid), "ThreadID": str(tid)}, [], None),
        ("Channel", {}, [], channel),
        ("Computer", {}, [], computer),
        ("Security", {"UserID": user_sid} if user_sid else {}, [], None),
    ]
    if data_kind == "EventData":
        payload = ("EventData", {}, [("Data", {"Name": k} if k else {}, [], v if v != "" else None) for k, v in data], None)
    else:                                                        # UserData (e.g. 1102)
        payload = ("UserData", {}, [data], None)
    return ("Event", {"xmlns": NS}, [("System", {}, system, None), payload], None)


def write(path, events):
    """events: list of (when_utc, builder(rec_no) -> root)"""
    events = sorted(events, key=lambda e: e[0])
    chunks, cur = [], _Chunk()
    for i, (when, build) in enumerate(events, 1):
        root = build(i)
        if not cur.add(i, when, root):
            chunks.append(cur)
            cur = _Chunk()
            assert cur.add(i, when, root)
    chunks.append(cur)
    hdr = bytearray(4096)
    hdr[0:8] = b"ElfFile\0"
    struct.pack_into("<QQQIHHHH", hdr, 8, 0, len(chunks) - 1, len(events) + 1, 128, 1, 3, 4096, len(chunks))
    struct.pack_into("<I", hdr, 120, 0)
    struct.pack_into("<I", hdr, 124, binascii.crc32(bytes(hdr[0:120])) & 0xFFFFFFFF)
    with open(path, "wb") as f:
        f.write(hdr)
        for c in chunks:
            f.write(c.finalize())
