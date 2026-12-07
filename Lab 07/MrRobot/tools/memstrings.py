"""List printable strings in the memory of a running process (DFIR101 Lab 07, FIVE/NINE).

  python memstrings.py <pid> [--grep REGEX] [--min N]

It does the same job as System Informer, Properties > Memory > Strings: it reads every
committed, readable region of the process and prints ASCII strings with their address.
Use it only inside the analysis VM, on a process you started yourself.
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import re

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD), ("Type", wt.DWORD)]


k32.OpenProcess.restype = wt.HANDLE
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]

MEM_COMMIT, PAGE_NOACCESS, PAGE_GUARD = 0x1000, 0x01, 0x100
TYPES = {0x1000000: "image", 0x40000: "mapped", 0x20000: "private"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pid", type=int)
    ap.add_argument("--grep", default=None)
    ap.add_argument("--min", type=int, default=6)
    a = ap.parse_args()
    h = k32.OpenProcess(0x0410, False, a.pid)  # QUERY_INFORMATION | VM_READ
    if not h:
        raise SystemExit(f"cannot open process {a.pid} (error {ctypes.get_last_error()})")
    pat = re.compile(a.grep) if a.grep else None
    rx = re.compile(rb"[\x20-\x7e]{%d,}" % a.min)
    addr, mbi = 0, MBI()
    while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        size = mbi.RegionSize
        if mbi.State == MEM_COMMIT and not mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD):
            buf = ctypes.create_string_buffer(size)
            n = ctypes.c_size_t()
            if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(n)):
                for m in rx.finditer(buf.raw[:n.value]):
                    s = m.group().decode()
                    if pat is None or pat.search(s):
                        print(f"0x{addr + m.start():012x}  {TYPES.get(mbi.Type, '?'):7}  {s}")
        addr += size
        if addr >= 0x7FFFFFFFFFFF:
            break


if __name__ == "__main__":
    main()
