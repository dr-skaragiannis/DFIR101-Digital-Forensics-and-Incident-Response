"""Minimal FAT32 disk-image builder (MBR + one FAT32 partition) with full timestamp control,
long file names and recoverable deleted entries."""
import datetime, struct

SECTOR = 512
SPC = 8                      # sectors per cluster -> 4 KiB clusters
CLUSTER = SECTOR * SPC
RESERVED = 32
NFATS = 2
PART_LBA = 2048
EOC = 0x0FFFFFFF


def fat_dt(dt):
    d = ((dt.year - 1980) << 9) | (dt.month << 5) | dt.day
    t = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    tenth = (dt.second % 2) * 100 + dt.microsecond // 10000
    return d, t, tenth


class Node:
    def __init__(self, name, is_dir, data=b"", times=None, deleted=False, attr=None):
        self.name, self.is_dir, self.data, self.deleted = name, is_dir, data, deleted
        now = datetime.datetime(2031, 1, 5, 9, 0, 0)
        c, m, a = (times or (now, now, now))
        self.ctime, self.mtime, self.atime = c, m, a
        self.attr = attr if attr is not None else (0x10 if is_dir else 0x20)
        self.children = []
        self.first = 0
        self.short = None


class Fat32Image:
    def __init__(self, size_mb, label="NO NAME", volume_id=0x5A1C0DE5):
        self.total = size_mb * 1024 * 1024 // SECTOR
        self.label = label.upper()[:11].ljust(11)
        self.vid = volume_id
        self.root = Node("", True)
        self.root.first = 2

    # ---------- tree building ----------
    def _find(self, parts, create=False, times=None):
        node = self.root
        for p in parts:
            nxt = next((c for c in node.children if c.name.lower() == p.lower() and not c.deleted), None)
            if nxt is None:
                if not create:
                    raise KeyError("/".join(parts))
                nxt = Node(p, True, times=times)
                node.children.append(nxt)
            node = nxt
        return node

    def mkdir(self, path, times=None, attr=None):
        parts = [p for p in path.strip("/").split("/") if p]
        node = self._find(parts, create=True, times=times)
        if times:
            node.ctime, node.mtime, node.atime = times
        if attr is not None:
            node.attr = attr
        return node

    def add_file(self, path, data, times=None, deleted=False, attr=None):
        parts = [p for p in path.strip("/").split("/") if p]
        parent = self._find(parts[:-1], create=True, times=times)
        node = Node(parts[-1], False, data, times, deleted, attr)
        parent.children.append(node)
        return node

    # ---------- name handling ----------
    @staticmethod
    def _needs_lfn(name):
        if name in (".", ".."):
            return False
        base, _, ext = name.rpartition(".") if "." in name else (name, "", "")
        ok = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&")
        return (not base or len(base) > 8 or len(ext) > 3 or name != name.upper()
                or any(ch not in ok for ch in base + ext) or name.count(".") > 1)

    def _short_name(self, name, used):
        if name in (".", ".."):
            return name.ljust(11).encode()
        if "." in name and not name.startswith("."):
            base, ext = name.rsplit(".", 1)
        else:
            base, ext = name, ""
        clean = lambda s: "".join(ch for ch in s.upper() if ch.isalnum() or ch in "$%'-_@~`!(){}^#&")
        b, e = clean(base), clean(ext)[:3]
        if not self._needs_lfn(name):
            cand = b.ljust(8) + e.ljust(3)
            if cand not in used:
                used.add(cand)
                return cand.encode()
        for i in range(1, 999999):
            tail = f"~{i}"
            cand = (b[: 8 - len(tail)] + tail).ljust(8) + e.ljust(3)
            if cand not in used:
                used.add(cand)
                return cand.encode()

    @staticmethod
    def _lfn_entries(name, short):
        chk = 0
        for ch in short:
            chk = (((chk & 1) << 7) | (chk >> 1)) + ch & 0xFF
        u = name.encode("utf-16-le") + b"\0\0"
        chunks = [u[i:i + 26] for i in range(0, len(u), 26)]
        chunks[-1] = chunks[-1].ljust(26, b"\xff")
        ents = []
        for i, ch in enumerate(chunks, 1):
            seq = i | (0x40 if i == len(chunks) else 0)
            e = bytes([seq]) + ch[0:10] + bytes([0x0F, 0, chk]) + ch[10:22] + b"\0\0" + ch[22:26]
            ents.append(e)
        return list(reversed(ents))

    # ---------- layout ----------
    def _dir_bytes(self, node, parent_first):
        used, out = set(), bytearray()
        def entry(short, n, first):
            cd, ct, ctt = fat_dt(n.ctime)
            md, mt, _ = fat_dt(n.mtime)
            ad, _, _ = fat_dt(n.atime)
            size = 0 if n.is_dir else len(n.data)
            return short + struct.pack("<BBBHHHHHHHI", n.attr, 0, ctt, ct, cd, ad, first >> 16, mt, md, first & 0xFFFF, size)
        if node is self.root:
            out += self.label.encode() + struct.pack("<BBBHHHHHHHI", 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        else:
            out += entry(b".          ", node, node.first)
            out += entry(b"..         ", node, 0 if parent_first == 2 else parent_first)
        for c in node.children:
            short = self._short_name(c.name, used)
            lfn = self._lfn_entries(c.name, short) if self._needs_lfn(c.name) else []
            ents = lfn + [entry(short, c, c.first)]
            if c.deleted:
                ents = [b"\xe5" + e[1:] for e in ents]
            for e in ents:
                out += e
        return bytes(out)

    def _assign(self, node, nxt, parent_first):
        """Assign clusters depth-first; directories get generous fixed size."""
        if node is not self.root:
            node.first = nxt
            n = max(1, -(-len(node.data) // CLUSTER)) if not node.is_dir else self._dir_clusters(node)
            node.nclus = n
            nxt += n
        else:
            node.nclus = self._dir_clusters(node)
            nxt = 2 + node.nclus
        for c in node.children:
            nxt = self._assign(c, nxt, node.first)
        return nxt

    def _dir_clusters(self, node):
        ents = 2 + sum(1 + (len(c.name) // 13 + 1 if self._needs_lfn(c.name) else 0) for c in node.children)
        return max(1, -(-ents * 32 // CLUSTER))

    def write(self, out_path, disk_signature=0x1C0DE2031):
        part_sectors = self.total - PART_LBA
        clusters_est = part_sectors // SPC
        fatsz = -(-(clusters_est + 2) * 4 // SECTOR)
        data_start = RESERVED + NFATS * fatsz
        nclusters = (part_sectors - data_start) // SPC
        last = self._assign(self.root, 2, 2)
        if last - 2 > nclusters:
            raise ValueError("image too small")
        fat = [0] * (nclusters + 2)
        fat[0], fat[1] = 0x0FFFFFF8, 0x0FFFFFFF

        def chain(node):
            if node.deleted:
                return
            for i in range(node.nclus):
                c = node.first + i
                fat[c] = c + 1 if i < node.nclus - 1 else EOC

        def walk(node, parent_first, live=True):
            if node is self.root or live:
                chain(node) if not (node is not self.root and node.deleted) else None
            for c in node.children:
                walk(c, node.first, live and not c.deleted)
        walk(self.root, 2)
        free = sum(1 for v in fat[2:] if v == 0)

        img = open(out_path, "wb")
        img.truncate(self.total * SECTOR)
        # MBR
        mbr = bytearray(512)
        mbr[440:444] = struct.pack("<I", disk_signature & 0xFFFFFFFF)
        pe = struct.pack("<B3sB3sII", 0x00, b"\xfe\xff\xff", 0x0C, b"\xfe\xff\xff", PART_LBA, part_sectors)
        mbr[446:462] = pe
        mbr[510:512] = b"\x55\xaa"
        img.seek(0); img.write(mbr)
        # boot sector
        bs = bytearray(512)
        bs[0:3] = b"\xeb\x58\x90"; bs[3:11] = b"MSWIN4.1"
        struct.pack_into("<HBHBHHBHHHII", bs, 11, SECTOR, SPC, RESERVED, NFATS, 0, 0, 0xF8, 0, 63, 255, PART_LBA, part_sectors)
        struct.pack_into("<IHHIHH", bs, 36, fatsz, 0, 0, 2, 1, 6)
        struct.pack_into("<BBBI", bs, 64, 0x80, 0, 0x29, self.vid)
        bs[71:82] = self.label.encode(); bs[82:90] = b"FAT32   "; bs[510:512] = b"\x55\xaa"
        fsinfo = bytearray(512)
        struct.pack_into("<I", fsinfo, 0, 0x41615252); struct.pack_into("<I", fsinfo, 484, 0x61417272)
        struct.pack_into("<II", fsinfo, 488, free, last); fsinfo[510:512] = b"\x55\xaa"
        base = PART_LBA * SECTOR
        for off in (0, 6):
            img.seek(base + off * SECTOR); img.write(bs)
            img.seek(base + (off + 1) * SECTOR); img.write(fsinfo)
        fatbytes = struct.pack(f"<{len(fat)}I", *fat)
        for i in range(NFATS):
            img.seek(base + (RESERVED + i * fatsz) * SECTOR); img.write(fatbytes)
        data_base = base + data_start * SECTOR

        def emit(node, parent_first):
            blob = self._dir_bytes(node, parent_first) if node.is_dir else node.data
            img.seek(data_base + (node.first - 2) * CLUSTER)
            img.write(blob)
            for c in node.children:
                emit(c, node.first)
        emit(self.root, 2)
        img.close()
        return {"part_lba": PART_LBA, "fatsz": fatsz, "data_start": data_start, "clusters": nclusters, "used": last - 2}
