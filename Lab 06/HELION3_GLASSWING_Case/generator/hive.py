"""Create real registry hive files offline via RegLoadAppKey (no admin needed)."""
import ctypes, datetime, os
from ctypes import wintypes as wt

advapi = ctypes.WinDLL("advapi32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
HKEY = ctypes.c_void_p
KEY_ALL_ACCESS = 0xF003F
REG_PROCESS_APPKEY = 1

REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11

advapi.RegLoadAppKeyW.argtypes = [wt.LPCWSTR, ctypes.POINTER(HKEY), wt.DWORD, wt.DWORD, wt.DWORD]
advapi.RegCreateKeyExW.argtypes = [HKEY, wt.LPCWSTR, wt.DWORD, wt.LPWSTR, wt.DWORD, wt.DWORD,
                                   ctypes.c_void_p, ctypes.POINTER(HKEY), ctypes.POINTER(wt.DWORD)]
advapi.RegSetValueExW.argtypes = [HKEY, wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_char_p, wt.DWORD]
advapi.RegCloseKey.argtypes = [HKEY]
advapi.RegFlushKey.argtypes = [HKEY]
ntdll.NtSetInformationKey.argtypes = [HKEY, ctypes.c_int, ctypes.c_void_p, wt.ULONG]


def filetime(dt):
    """datetime (UTC) -> FILETIME int."""
    return int((dt - datetime.datetime(1601, 1, 1)).total_seconds() * 10_000_000)


def _check(rc, what):
    if rc:
        raise OSError(rc, f"{what} failed: {ctypes.FormatError(rc)}")


def encode(vtype, data):
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return (data + "\0").encode("utf-16-le")
    if vtype == REG_MULTI_SZ:
        return ("\0".join(data) + "\0\0").encode("utf-16-le")
    if vtype == REG_DWORD:
        return int(data).to_bytes(4, "little")
    if vtype == REG_QWORD:
        return int(data).to_bytes(8, "little")
    return bytes(data)


def build(path, keys):
    """keys: list of (keypath, lastwrite_datetime_or_None, {name: (type, data)})."""
    if os.path.exists(path):
        os.remove(path)
    for ext in (".LOG1", ".LOG2"):
        if os.path.exists(path + ext):
            os.remove(path + ext)
    root = HKEY()
    _check(advapi.RegLoadAppKeyW(path, ctypes.byref(root), KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0), "RegLoadAppKey")
    # create all keys and values first, then stamp times deepest-first so parents keep their own stamps
    handles = {}
    for kp, when, values in keys:
        h = HKEY()
        _check(advapi.RegCreateKeyExW(root, kp, 0, None, 0, KEY_ALL_ACCESS, None, ctypes.byref(h), None), f"create {kp}")
        for name, (vt, data) in values.items():
            raw = encode(vt, data)
            _check(advapi.RegSetValueExW(h, name, 0, vt, raw, len(raw)), f"set {kp}\\{name}")
        handles[kp] = (h, when)
    for kp in sorted(handles, key=lambda k: -k.count("\\")):
        h, when = handles[kp]
        if when is not None:
            ft = ctypes.c_longlong(filetime(when))
            st = ntdll.NtSetInformationKey(h, 0, ctypes.byref(ft), 8)
            if st:
                raise OSError(st, f"NtSetInformationKey {kp}: {st:#x}")
        advapi.RegFlushKey(h)
        advapi.RegCloseKey(h)
    advapi.RegFlushKey(root)
    advapi.RegCloseKey(root)
