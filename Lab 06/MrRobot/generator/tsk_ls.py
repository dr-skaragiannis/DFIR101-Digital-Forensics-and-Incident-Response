"""Recursive TSK listing of an image (validation helper)."""
import datetime, sys
import pytsk3

img = pytsk3.Img_Info(sys.argv[1])
vs = pytsk3.Volume_Info(img)
part = [p for p in vs if p.len > 2048 and p.flags == pytsk3.TSK_VS_PART_FLAG_ALLOC][0]
fs = pytsk3.FS_Info(img, offset=part.start * 512)
print("FS type:", fs.info.ftype, "block", fs.info.block_size)


def walk(d, path, depth=0):
    for e in d:
        n = e.info.name.name.decode("utf-8", "replace")
        if n in (".", "..") or not e.info.meta or n.startswith("$"):
            continue
        m = e.info.meta
        flag = "DEL" if e.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC else "   "
        mt = datetime.datetime.utcfromtimestamp(m.mtime).strftime("%Y-%m-%d %H:%M:%S")
        print(f"{flag} {mt} {m.size:>9} {path}/{n}")
        if m.type == pytsk3.TSK_FS_META_TYPE_DIR and depth < 12 and flag == "   ":
            walk(e.as_directory(), path + "/" + n, depth + 1)
        elif flag == "DEL" and len(sys.argv) > 2:
            data = e.read_random(0, min(m.size, 64))
            print("      ->", data[:64])


walk(fs.open_dir("/"), "")
