"""DFIR101 Lab 07: static triage of a PE file with pefile.

Usage:
    python pe_triage.py <file> [hdr] [sec] [imp] [exp] [ver] [sig] [dbg] [warn]

With no section names every section is printed. The script only reads the file;
it never executes it.
"""
import datetime
import hashlib
import sys
import textwrap

import pefile

SECTIONS = {"hdr", "sec", "imp", "exp", "ver", "sig", "dbg", "warn"}


def name(section):
    return section.Name.rstrip(bytes(1)).decode(errors="replace")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    path = sys.argv[1]
    want = set(sys.argv[2:]) or SECTIONS
    data = open(path, "rb").read()
    pe = pefile.PE(data=data)

    print(f"File   : {path} ({len(data)} bytes)")
    print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")

    if "warn" in want:
        for w in pe.get_warnings():
            print("WARNING:", w)

    if "hdr" in want:
        fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        ts = datetime.datetime.fromtimestamp(fh.TimeDateStamp, datetime.timezone.utc)
        ep = pe.get_section_by_rva(oh.AddressOfEntryPoint)
        print("\n[headers]")
        print(f"e_lfanew            : {hex(pe.DOS_HEADER.e_lfanew)}")
        print(f"Machine             : {hex(fh.Machine)} ({pefile.MACHINE_TYPE.get(fh.Machine, '?')})")
        print(f"NumberOfSections    : {fh.NumberOfSections}")
        print(f"TimeDateStamp       : {hex(fh.TimeDateStamp)} -> {ts:%Y-%m-%d %H:%M:%S} UTC")
        print(f"Type                : {'DLL' if pe.is_dll() else 'EXE'}, "
              f"{'PE32+' if oh.Magic == 0x20b else 'PE32'}, "
              f"{pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, oh.Subsystem)}")
        print(f"AddressOfEntryPoint : {hex(oh.AddressOfEntryPoint)} "
              f"(section: {name(ep) if ep else 'none, inside the headers'})")
        print(f"ImageBase           : {hex(oh.ImageBase)}")
        print(f"CheckSum            : header {hex(oh.CheckSum)}, computed {hex(pe.generate_checksum())}")

    if "sec" in want:
        print(f"\n[sections]\n{'Name':8} {'VirtAddr':>9} {'VirtSize':>9} {'RawSize':>8}  Entropy  Flags")
        for s in pe.sections:
            flags = "".join(c if s.Characteristics & m else "-" for c, m in
                            (("R", 0x40000000), ("W", 0x80000000), ("X", 0x20000000)))
            print(f"{name(s):8} {hex(s.VirtualAddress):>9} {hex(s.Misc_VirtualSize):>9} "
                  f"{hex(s.SizeOfRawData):>8}  {s.get_entropy():6.2f}   {flags}")

    if "imp" in want and hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        print("\n[imports]")
        for d in pe.DIRECTORY_ENTRY_IMPORT:
            funcs = [i.name.decode() if i.name else f"ord#{i.ordinal}" for i in d.imports]
            print(textwrap.fill(", ".join(funcs), 104, initial_indent=f"{d.dll.decode()} ({len(funcs)}): ",
                                subsequent_indent="    "))
        print("imphash:", pe.get_imphash())

    if "exp" in want and hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        exports = pe.DIRECTORY_ENTRY_EXPORT.symbols
        forwarded = [e for e in exports if e.forwarder]
        print(f"\n[exports] total {len(exports)}, forwarded {len(forwarded)}")
        targets = {}
        for e in forwarded:
            dll = e.forwarder.decode().split(".")[0]
            targets[dll] = targets.get(dll, 0) + 1
        for dll, n in sorted(targets.items(), key=lambda x: -x[1])[:5]:
            print(f"  forwarded to {dll:38} {n}")
        for fn in (b"CreateProcessW", b"VirtualAlloc", b"WriteProcessMemory", b"HeapAlloc"):
            for e in exports:
                if e.name == fn:
                    where = "-> " + e.forwarder.decode() if e.forwarder else "RVA " + hex(e.address)
                    print(f"  {fn.decode():20} ordinal {e.ordinal:4}  {where}")

    if "ver" in want and hasattr(pe, "FileInfo"):
        print("\n[version info]")
        for fi in pe.FileInfo:
            for entry in fi:
                if entry.Key == b"StringFileInfo":
                    for table in entry.StringTable:
                        for k, v in table.entries.items():
                            print(f"{k.decode():18}: {v.decode(errors='replace')}")

    if "sig" in want:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        print(f"\n[authenticode] security directory: offset {hex(d.VirtualAddress)}, size {hex(d.Size)}"
              f" -> {'signed (embedded signature)' if d.Size else 'no embedded signature'}")

    if "dbg" in want:
        print("\n[debug directory]")
        for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
            kind = pefile.DEBUG_TYPE.get(d.struct.Type, d.struct.Type)
            ts = datetime.datetime.fromtimestamp(d.struct.TimeDateStamp, datetime.timezone.utc)
            line = f"{kind:30} {ts:%Y-%m-%d %H:%M:%S} UTC"
            if d.entry is not None and hasattr(d.entry, "PdbFileName"):
                line += f"  PDB: {d.entry.PdbFileName.rstrip(bytes(1)).decode(errors='replace')}"
            print(line)


if __name__ == "__main__":
    main()
