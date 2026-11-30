"""Build SYSTEM, SOFTWARE and NTUSER.DAT hives for FSOC-ARCADE-02."""
import codecs, struct, sys, uuid
import hive
from hive import REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ
from story import *

OUT = sys.argv[1]
ft = hive.filetime


def systime(dt):
    t = local(dt)
    return struct.pack("<8H", t.year, t.month, (t.weekday() + 1) % 7, t.day, t.hour, t.minute, t.second, 0)


VOLGUID = "{5e1f0509-e7c0-11e4-8a2b-806e6f6e6963}"
USBDISK_CLASS = "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
CS = "ControlSet001"
DEVPROP = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"
FT_TYPE = 0xFFFF0010

sdr = f"Disk&Ven_Generic&Prod_STORAGE_DEVICE&Rev_1404\\{SD_READER_SN}&0"
kgs = f"Disk&Ven_Kingston&Prod_DataTraveler_G4&Rev_PMAP\\{KINGSTON_SN}&0"
first_sd, last_sd, rem_sd = L(2015, 4, 26, 21, 14, 7), L(2015, 4, 27, 23, 2, 51), L(2015, 4, 27, 23, 40, 12)
first_kg, last_kg, rem_kg = L(2015, 4, 2, 19, 30, 2), L(2015, 5, 10, 22, 8, 44), L(2015, 5, 10, 22, 31, 9)
mounted = lambda s: ("_??_USBSTOR#" + s.replace("\\", "#") + "#" + USBDISK_CLASS).encode("utf-16-le")
bam = lambda t: (REG_BINARY, struct.pack("<QQQ", ft(t), 0, 0))
U = f"\\Device\\HarddiskVolume2\\Users\\{USER}"

system = [
    ("Select", L(2015, 3, 30, 22), {"Current": (REG_DWORD, 1), "Default": (REG_DWORD, 1), "LastKnownGood": (REG_DWORD, 1), "Failed": (REG_DWORD, 0)}),
    (f"{CS}\\Control\\ComputerName\\ComputerName", L(2015, 3, 30, 22), {"ComputerName": (REG_SZ, COMPUTER)}),
    (f"{CS}\\Control\\TimeZoneInformation", L(2015, 3, 30, 22), {
        "TimeZoneKeyName": (REG_SZ, "Eastern Standard Time"), "Bias": (REG_DWORD, 300), "ActiveTimeBias": (REG_DWORD, 240),
        "StandardName": (REG_SZ, "@tzres.dll,-112"), "DaylightName": (REG_SZ, "@tzres.dll,-111"), "DynamicDaylightTimeDisabled": (REG_DWORD, 0)}),
    (f"{CS}\\Control\\Windows", L(2015, 5, 11, 23, 41), {"ShutdownTime": (REG_BINARY, struct.pack("<Q", ft(L(2015, 5, 11, 23, 41, 37))))}),
    (f"{CS}\\Services\\Tcpip\\Parameters", L(2015, 3, 30, 22), {"Hostname": (REG_SZ, COMPUTER), "Domain": (REG_SZ, "")}),
    (f"{CS}\\Services\\Tcpip\\Parameters\\Interfaces\\{{c0ffee09-5a1e-4b2e-9f31-0c0de15f0c1e}}", L(2015, 5, 11, 18, 2), {
        "DhcpIPAddress": (REG_SZ, "10.0.42.17"), "DhcpServer": (REG_SZ, "10.0.42.1"), "DhcpDefaultGateway": (REG_MULTI_SZ, ["10.0.42.1"]),
        "DhcpDomain": (REG_SZ, "funsociety.lan"), "DhcpNameServer": (REG_SZ, "10.0.42.1")}),
    (f"{CS}\\Enum\\USBSTOR\\{sdr}", last_sd, {"FriendlyName": (REG_SZ, "Generic STORAGE DEVICE USB Device"), "Service": (REG_SZ, "disk")}),
    (f"{CS}\\Enum\\USBSTOR\\{sdr}\\{DEVPROP}\\0064", first_sd, {"": (FT_TYPE, struct.pack("<Q", ft(first_sd)))}),
    (f"{CS}\\Enum\\USBSTOR\\{sdr}\\{DEVPROP}\\0066", last_sd, {"": (FT_TYPE, struct.pack("<Q", ft(last_sd)))}),
    (f"{CS}\\Enum\\USBSTOR\\{sdr}\\{DEVPROP}\\0067", rem_sd, {"": (FT_TYPE, struct.pack("<Q", ft(rem_sd)))}),
    (f"{CS}\\Enum\\USBSTOR\\{kgs}", last_kg, {"FriendlyName": (REG_SZ, "Kingston DataTraveler G4 USB Device"), "Service": (REG_SZ, "disk")}),
    (f"{CS}\\Enum\\USBSTOR\\{kgs}\\{DEVPROP}\\0064", first_kg, {"": (FT_TYPE, struct.pack("<Q", ft(first_kg)))}),
    (f"{CS}\\Enum\\USBSTOR\\{kgs}\\{DEVPROP}\\0066", last_kg, {"": (FT_TYPE, struct.pack("<Q", ft(last_kg)))}),
    (f"{CS}\\Enum\\USBSTOR\\{kgs}\\{DEVPROP}\\0067", rem_kg, {"": (FT_TYPE, struct.pack("<Q", ft(rem_kg)))}),
    (f"{CS}\\Enum\\USB\\VID_8564&PID_4000\\{SD_READER_SN}", last_sd, {"DeviceDesc": (REG_SZ, "USB Mass Storage Device"), "Service": (REG_SZ, "USBSTOR"), "Mfg": (REG_SZ, "Transcend Information, Inc.")}),
    (f"{CS}\\Enum\\USB\\VID_0951&PID_1666\\{KINGSTON_SN}", last_kg, {"DeviceDesc": (REG_SZ, "USB Mass Storage Device"), "Service": (REG_SZ, "USBSTOR"), "Mfg": (REG_SZ, "Kingston")}),
    (f"{CS}\\Enum\\USB\\VID_18D1&PID_4EE1\\{PHONE_SN}", L(2015, 4, 18, 23, 55, 10), {
        "DeviceDesc": (REG_SZ, "Nexus 5"), "FriendlyName": (REG_SZ, "Nexus 5"), "Mfg": (REG_SZ, "LGE"), "Service": (REG_SZ, "WUDFRd")}),
    ("MountedDevices", L(2015, 5, 10, 22, 8, 45), {
        "\\DosDevices\\C:": (REG_BINARY, bytes.fromhex("0905e0c0") + struct.pack("<Q", 0x100000)),
        "\\DosDevices\\E:": (REG_BINARY, mounted(sdr)), "\\DosDevices\\F:": (REG_BINARY, mounted(kgs)),
        f"\\??\\Volume{VOLGUID}": (REG_BINARY, mounted(sdr))}),
    (f"{CS}\\Control\\Print\\Printers\\Microsoft Print to PDF", L(2015, 3, 30, 22, 30), {
        "Name": (REG_SZ, "Microsoft Print to PDF"), "Port": (REG_SZ, "PORTPROMPT:"), "Printer Driver": (REG_SZ, "Microsoft Print To PDF")}),
    (f"{CS}\\Services\\bam\\State\\UserSettings\\{SID}", L(2015, 5, 11, 23, 30, 2), {
        f"{U}\\Desktop\\Tor Browser\\Browser\\firefox.exe": bam(L(2015, 5, 9, 23, 58, 10)),
        "\\Device\\HarddiskVolume2\\Program Files (x86)\\HexChat\\hexchat.exe": bam(L(2015, 5, 10, 1, 12, 40)),
        "\\Device\\HarddiskVolume2\\Program Files (x86)\\Mozilla Thunderbird\\thunderbird.exe": bam(L(2015, 5, 10, 21, 40, 3)),
        f"{U}\\Downloads\\Win32DiskImager-0.9.5\\Win32DiskImager.exe": bam(L(2015, 4, 26, 21, 31, 50)),
        "\\Device\\HarddiskVolume2\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe": bam(L(2015, 5, 11, 23, 30, 2)),
        "\\Device\\HarddiskVolume2\\Program Files\\7-Zip\\7zFM.exe": bam(L(2015, 5, 9, 21, 7, 33)),
        "\\Device\\HarddiskVolume2\\Windows\\System32\\mstsc.exe": bam(L(2015, 4, 15, 1, 42, 18)),
        "\\Device\\HarddiskVolume5\\fuxsocy_cfg.exe": bam(L(2015, 5, 10, 22, 12, 30)),
    }),
]


def uninst(name, ver, pub, date, loc):
    return (f"Microsoft\\Windows\\CurrentVersion\\Uninstall\\{name}", L(int(date[:4]), int(date[4:6]), int(date[6:]), 12), {
        "DisplayName": (REG_SZ, name), "DisplayVersion": (REG_SZ, ver), "Publisher": (REG_SZ, pub),
        "InstallDate": (REG_SZ, date), "InstallLocation": (REG_SZ, loc)})


def netprof(guid, name, created, last, cat=0):
    return (f"Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles\\{guid}", last, {
        "ProfileName": (REG_SZ, name), "Description": (REG_SZ, name), "Managed": (REG_DWORD, 0), "Category": (REG_DWORD, cat),
        "DateCreated": (REG_BINARY, systime(created)), "DateLastConnected": (REG_BINARY, systime(last)), "NameType": (REG_DWORD, 71)})


def netsig(guid, name, mac):
    return (f"Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged\\{uuid.uuid5(uuid.NAMESPACE_DNS, name).hex.upper()}", None, {
        "ProfileGuid": (REG_SZ, guid), "Description": (REG_SZ, name), "FirstNetwork": (REG_SZ, name), "DefaultGatewayMac": (REG_BINARY, bytes.fromhex(mac))})


software = [
    ("Microsoft\\Windows NT\\CurrentVersion", L(2015, 4, 20, 3), {
        "ProductName": (REG_SZ, "Windows 8.1 Pro"), "EditionID": (REG_SZ, "Professional"), "CurrentBuild": (REG_SZ, "9600"),
        "CurrentVersion": (REG_SZ, "6.3"), "RegisteredOwner": (REG_SZ, "sam"), "RegisteredOrganization": (REG_SZ, "fun society"),
        "InstallDate": (REG_DWORD, int((L(2015, 3, 30, 22, 4, 11) - hive.datetime.datetime(1970, 1, 1)).total_seconds())),
        "SystemRoot": (REG_SZ, "C:\\Windows"), "ProductId": (REG_SZ, "00261-50000-00000-AA509")}),
    (f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{SID}", L(2015, 3, 30, 22, 20), {
        "ProfileImagePath": (REG_EXPAND_SZ, f"C:\\Users\\{USER}"), "Flags": (REG_DWORD, 0), "State": (REG_DWORD, 0)}),
    ("Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18", L(2015, 3, 30, 22), {"ProfileImagePath": (REG_EXPAND_SZ, "%systemroot%\\system32\\config\\systemprofile")}),
    uninst("Mozilla Firefox 37.0.2 (x86 en-US)", "37.0.2", "Mozilla", "20150331", "C:\\Program Files (x86)\\Mozilla Firefox"),
    uninst("Mozilla Thunderbird 31.6.0 (x86 en-US)", "31.6.0", "Mozilla", "20150331", "C:\\Program Files (x86)\\Mozilla Thunderbird"),
    uninst("HexChat", "2.10.2", "HexChat", "20150331", "C:\\Program Files (x86)\\HexChat"),
    uninst("7-Zip 9.38 (x64 edition)", "9.38.00.0", "Igor Pavlov", "20150401", "C:\\Program Files\\7-Zip"),
    uninst("PuTTY release 0.64", "0.64", "Simon Tatham", "20150401", "C:\\Program Files (x86)\\PuTTY"),
    uninst("Wireshark 1.12.4 (64-bit)", "1.12.4", "The Wireshark developer community", "20150402", "C:\\Program Files\\Wireshark"),
    uninst("VLC media player", "2.2.0", "VideoLAN", "20150402", "C:\\Program Files\\VideoLAN\\VLC"),
    netprof("{0B1F5C3D-2A8E-4F11-9C4D-7E1A2B3C0501}", "funsociety", L(2015, 3, 30, 22, 25), L(2015, 5, 11, 18, 2, 9)),
    netprof("{5A2E9B70-1C3D-4E8F-A1B2-C3D4E5F60502}", "ALLSAFE-GUEST", L(2015, 4, 15, 1, 30, 4), L(2015, 4, 15, 2, 55, 40)),
    netprof("{9C8D7E6F-5A4B-4C3D-B2E1-F0A9B8C70503}", "SteelMountain-Visitor", L(2015, 4, 28, 14, 5, 12), L(2015, 4, 28, 14, 50, 31)),
    netprof("{3E4F5A6B-7C8D-4E9F-8A1B-2C3D4E5F0504}", "Bean&Byte_FreeWiFi", L(2015, 5, 2, 12, 31, 2), L(2015, 5, 2, 13, 48, 57)),
    netsig("{0B1F5C3D-2A8E-4F11-9C4D-7E1A2B3C0501}", "funsociety", "b827eb0509ff"),
    netsig("{5A2E9B70-1C3D-4E8F-A1B2-C3D4E5F60502}", "ALLSAFE-GUEST", "00180a77aa01"),
    netsig("{9C8D7E6F-5A4B-4C3D-B2E1-F0A9B8C70503}", "SteelMountain-Visitor", "0024a8c1d2e3"),
    netsig("{3E4F5A6B-7C8D-4E9F-8A1B-2C3D4E5F0504}", "Bean&Byte_FreeWiFi", "e4f4c6aa1b2c"),
]


def ua(count, focus, focus_ms, last):
    b = bytearray(72)
    struct.pack_into("<IIII", b, 0, 0, count, focus, focus_ms)
    struct.pack_into("<Q", b, 60, ft(last))
    return bytes(b)


r13 = lambda s: codecs.encode(s, "rot13")
UA = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"
F_DESK = "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"
F_PFX86 = "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}"
F_PF = "{6D809377-6AF0-444B-8957-A3773F02200E}"
F_SYS = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}"
ua_values = {
    r13(f"{F_DESK}\\Tor Browser\\Browser\\firefox.exe"): (REG_BINARY, ua(29, 33, 15_300_000, L(2015, 5, 9, 23, 58, 10))),
    r13(f"{F_PFX86}\\HexChat\\hexchat.exe"): (REG_BINARY, ua(41, 52, 21_700_000, L(2015, 5, 10, 1, 12, 40))),
    r13(f"{F_PFX86}\\Mozilla Thunderbird\\thunderbird.exe"): (REG_BINARY, ua(22, 30, 5_100_000, L(2015, 5, 10, 21, 40, 3))),
    r13(f"C:\\Users\\{USER}\\Downloads\\Win32DiskImager-0.9.5\\Win32DiskImager.exe"): (REG_BINARY, ua(2, 3, 610_000, L(2015, 4, 26, 21, 31, 50))),
    r13("F:\\fuxsocy_cfg.exe"): (REG_BINARY, ua(1, 0, 0, L(2015, 5, 10, 22, 12, 30))),
    r13(f"{F_SYS}\\WindowsPowerShell\\v1.0\\powershell.exe"): (REG_BINARY, ua(7, 9, 1_200_000, L(2015, 5, 11, 23, 30, 2))),
    r13(f"{F_SYS}\\mstsc.exe"): (REG_BINARY, ua(3, 4, 2_400_000, L(2015, 4, 15, 1, 42, 18))),
    r13(f"{F_PF}\\7-Zip\\7zFM.exe"): (REG_BINARY, ua(4, 5, 300_000, L(2015, 5, 9, 21, 7, 33))),
    r13(f"{F_PF}\\VideoLAN\\VLC\\vlc.exe"): (REG_BINARY, ua(63, 70, 61_000_000, L(2015, 5, 11, 2, 15, 0))),
}


def mru_list(items):
    vals = {str(i): (REG_BINARY, (s + "\0").encode("utf-16-le")) for i, s in enumerate(items)}
    vals["MRUListEx"] = (REG_BINARY, b"".join(struct.pack("<I", i) for i in range(len(items))) + b"\xff\xff\xff\xff")
    return vals


def recentdocs(names):
    vals = {str(i): (REG_BINARY, (n + "\0").encode("utf-16-le") + b"\x5e\x00\x32\x00" + n.encode("ascii", "ignore") + b"\0") for i, n in enumerate(names)}
    vals["MRUListEx"] = (REG_BINARY, b"".join(struct.pack("<I", i) for i in range(len(names))) + b"\xff\xff\xff\xff")
    return vals


ntuser = [
    (UA, L(2015, 5, 11, 23, 30), ua_values),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Run", L(2015, 4, 1, 20, 2), {
        "HexChat": (REG_SZ, "\"C:\\Program Files (x86)\\HexChat\\hexchat.exe\" --minimize=2")}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery", L(2015, 5, 11, 23, 12, 2),
     mru_list(["colby", "cs30", "steel", "keys", "tyrell"])),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", L(2015, 5, 10, 22, 9, 30), {
        "url1": (REG_SZ, "F:\\"), "url2": (REG_SZ, f"C:\\Users\\{USER}\\Documents\\backup"), "url3": (REG_SZ, "E:\\boot"),
        "url4": (REG_SZ, "C:\\Windows\\System32\\drivers\\etc")}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", L(2015, 5, 11, 23, 29, 58), {
        "a": (REG_SZ, "powershell -nop\\1"), "b": (REG_SZ, "mstsc /v:10.31.7.30\\1"), "c": (REG_SZ, "notepad C:\\Windows\\System32\\drivers\\etc\\hosts\\1"),
        "d": (REG_SZ, "cmd\\1"), "MRUList": (REG_SZ, "acbd")}),
    (f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\{VOLGUID}", L(2015, 4, 27, 23, 2, 52), {"_LabelFromReg": (REG_SZ, SD_LABEL)}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\{5e1f0509-e7c0-11e4-8a2b-806e6f6e6964}", L(2015, 5, 10, 22, 8, 45), {"_LabelFromReg": (REG_SZ, "ROBOT")}),
    ("Software\\Microsoft\\Terminal Server Client\\Default", L(2015, 4, 15, 1, 42, 18), {"MRU0": (REG_SZ, "10.31.7.30"), "MRU1": (REG_SZ, "cs30.ecorp.local")}),
    ("Software\\Microsoft\\Terminal Server Client\\Servers\\10.31.7.30", L(2015, 4, 15, 1, 42, 19), {"UsernameHint": (REG_SZ, "ALLSAFE\\ealderson")}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", L(2015, 5, 11, 23, 10, 40),
     recentdocs(["cs30_incident_notes.txt", "fsociety00.dat", "eps1.4_3xpl0its.wmv", "keys.7z", "sm_floorplan.png", "journal_0510.txt"])),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.txt", L(2015, 5, 11, 23, 10, 40),
     recentdocs(["journal_0510.txt", "cs30_incident_notes.txt"])),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.wmv", L(2015, 4, 28, 22, 11, 3), recentdocs(["eps1.4_3xpl0its.wmv"])),
    ("Software\\HexChat", L(2015, 5, 10, 1, 12, 40), {"LastNick": (REG_SZ, "samsepi0l"), "LastServer": (REG_SZ, IRC_NET)}),
    ("Environment", L(2015, 3, 30, 22, 20), {"TEMP": (REG_EXPAND_SZ, "%USERPROFILE%\\AppData\\Local\\Temp")}),
]

hive.build(f"{OUT}\\SYSTEM", system)
hive.build(f"{OUT}\\SOFTWARE", software)
hive.build(f"{OUT}\\NTUSER.DAT", ntuser)
print("hives ok")
