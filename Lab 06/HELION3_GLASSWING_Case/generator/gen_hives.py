"""Build SYSTEM, SOFTWARE and NTUSER.DAT hives for VOSS-DECK."""
import codecs, struct, sys, uuid
import hive
from hive import REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD
from story import *

OUT = sys.argv[1]


def ft(dt):
    return hive.filetime(dt)


def systime(dt):
    """SYSTEMTIME 16 bytes (local time, as NetworkList stores it)."""
    t = local(dt)
    return struct.pack("<8H", t.year, t.month, (t.weekday() + 1) % 7, t.day, t.hour, t.minute, t.second, 0)


VOLGUID = "{9a1f2c44-7b3e-11ef-a0d4-806e6f6e6963}"
USBDISK_CLASS = "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"

# ---------------------------------------------------------------- SYSTEM
sandisk = f"Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\\{SANDISK_SN}&0"
kingston = f"Disk&Ven_Kingston&Prod_DataTraveler_3.0&Rev_PMAP\\{KINGSTON_SN}&0"
CS = "ControlSet001"
first_sd, last_sd, rem_sd = L(2031, 3, 12, 21, 47, 3), L(2031, 3, 13, 21, 58, 40), L(2031, 3, 13, 22, 5, 10)
first_ks, last_ks = L(2031, 1, 9, 8, 2, 11), L(2031, 3, 11, 8, 15, 0)
DEVPROP = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"
FT_TYPE = 0xFFFF0010   # DEVPROP_TYPE_FILETIME as stored by Windows

mounted_e = ("_??_USBSTOR#" + sandisk.replace("\\", "#") + "#" + USBDISK_CLASS).encode("utf-16-le")
mounted_f = ("_??_USBSTOR#" + kingston.replace("\\", "#") + "#" + USBDISK_CLASS).encode("utf-16-le")

system = [
    ("Select", L(2030, 11, 2, 14), {"Current": (REG_DWORD, 1), "Default": (REG_DWORD, 1), "LastKnownGood": (REG_DWORD, 1), "Failed": (REG_DWORD, 0)}),
    (f"{CS}\\Control\\ComputerName\\ComputerName", L(2030, 11, 2, 14), {"ComputerName": (REG_SZ, COMPUTER)}),
    (f"{CS}\\Control\\TimeZoneInformation", L(2030, 11, 2, 14), {
        "TimeZoneKeyName": (REG_SZ, "W. Europe Standard Time"), "Bias": (REG_DWORD, 0xFFFFFFC4),
        "ActiveTimeBias": (REG_DWORD, 0xFFFFFFC4), "StandardName": (REG_SZ, "@tzres.dll,-322"), "DaylightName": (REG_SZ, "@tzres.dll,-321")}),
    (f"{CS}\\Control\\Windows", L(2031, 3, 15, 0, 12), {"ShutdownTime": (REG_BINARY, struct.pack("<Q", ft(L(2031, 3, 15, 0, 12, 44))))}),
    (f"{CS}\\Services\\Tcpip\\Parameters", L(2030, 11, 2, 14), {"Hostname": (REG_SZ, COMPUTER), "Domain": (REG_SZ, "")}),
    (f"{CS}\\Services\\Tcpip\\Parameters\\Interfaces\\{{4b8e7d21-5c3a-4f0e-9a61-2d7c88e1f0a3}}", L(2031, 3, 14, 23, 41), {
        "DhcpIPAddress": (REG_SZ, "192.168.66.23"), "DhcpServer": (REG_SZ, "192.168.66.1"), "DhcpDefaultGateway": (REG_MULTI_SZ, ["192.168.66.1"]),
        "DhcpDomain": (REG_SZ, "vosshome.lan"), "LeaseObtainedTime": (REG_DWORD, 1931203260)}),
    # USB storage
    (f"{CS}\\Enum\\USBSTOR\\{sandisk}", last_sd, {
        "FriendlyName": (REG_SZ, "SanDisk Cruzer Blade USB Device"), "Service": (REG_SZ, "disk"),
        "HardwareID": (REG_MULTI_SZ, ["USBSTOR\\DiskSanDisk_Cruzer_Blade___1.00", "GenDisk"])}),
    (f"{CS}\\Enum\\USBSTOR\\{sandisk}\\{DEVPROP}\\0064", first_sd, {"": (FT_TYPE, struct.pack("<Q", ft(first_sd)))}),
    (f"{CS}\\Enum\\USBSTOR\\{sandisk}\\{DEVPROP}\\0066", last_sd, {"": (FT_TYPE, struct.pack("<Q", ft(last_sd)))}),
    (f"{CS}\\Enum\\USBSTOR\\{sandisk}\\{DEVPROP}\\0067", rem_sd, {"": (FT_TYPE, struct.pack("<Q", ft(rem_sd)))}),
    (f"{CS}\\Enum\\USBSTOR\\{kingston}", last_ks, {
        "FriendlyName": (REG_SZ, "Kingston DataTraveler 3.0 USB Device"), "Service": (REG_SZ, "disk")}),
    (f"{CS}\\Enum\\USBSTOR\\{kingston}\\{DEVPROP}\\0064", first_ks, {"": (FT_TYPE, struct.pack("<Q", ft(first_ks)))}),
    (f"{CS}\\Enum\\USBSTOR\\{kingston}\\{DEVPROP}\\0066", last_ks, {"": (FT_TYPE, struct.pack("<Q", ft(last_ks)))}),
    (f"{CS}\\Enum\\USB\\VID_0781&PID_5567\\{SANDISK_SN}", last_sd, {
        "DeviceDesc": (REG_SZ, "USB Mass Storage Device"), "Service": (REG_SZ, "USBSTOR"), "Mfg": (REG_SZ, "SanDisk")}),
    (f"{CS}\\Enum\\USB\\VID_0951&PID_1666\\{KINGSTON_SN}", last_ks, {
        "DeviceDesc": (REG_SZ, "USB Mass Storage Device"), "Service": (REG_SZ, "USBSTOR"), "Mfg": (REG_SZ, "Kingston")}),
    (f"{CS}\\Enum\\USB\\VID_04E8&PID_6860\\{SAMSUNG_SN}", L(2031, 3, 8, 23, 50, 2), {
        "DeviceDesc": (REG_SZ, "SAMSUNG Mobile USB Composite Device"), "FriendlyName": (REG_SZ, "Kurogane Kphone 9 (Galaxy S-series)"),
        "Service": (REG_SZ, "usbccgp")}),
    ("MountedDevices", L(2031, 3, 13, 21, 58, 41), {
        "\\DosDevices\\C:": (REG_BINARY, bytes.fromhex("1a3c5e7f") + struct.pack("<Q", 0x100000)),
        "\\DosDevices\\E:": (REG_BINARY, mounted_e),
        "\\DosDevices\\F:": (REG_BINARY, mounted_f),
        f"\\??\\Volume{VOLGUID}": (REG_BINARY, mounted_e)}),
    # Printers
    (f"{CS}\\Control\\Print\\Printers\\HP LaserJet Pro M404dn (Home)", L(2031, 3, 10, 18, 22, 51), {
        "Name": (REG_SZ, "HP LaserJet Pro M404dn (Home)"), "Port": (REG_SZ, "IP_192.168.66.40"),
        "Printer Driver": (REG_SZ, "HP Universal Printing PCL 6"), "Location": (REG_SZ, "Apartment 14B - study"),
        "Description": (REG_SZ, "home printer"), "Share Name": (REG_SZ, ""), "Attributes": (REG_DWORD, 0x840)}),
    (f"{CS}\\Control\\Print\\Printers\\Arcadia-L3-SecurePrint (Bldg C)", L(2031, 2, 20, 9, 5), {
        "Name": (REG_SZ, "Arcadia-L3-SecurePrint (Bldg C)"), "Port": (REG_SZ, "IP_10.20.3.50"),
        "Printer Driver": (REG_SZ, "Kyocera TASKalfa 4054ci KX"), "Location": (REG_SZ, "Helion-3 / Building C / Level 3 - badge release"),
        "Description": (REG_SZ, "Follow-me printing, audited by Arcadia CSIRT"), "Attributes": (REG_DWORD, 0x840)}),
    (f"{CS}\\Control\\Print\\Printers\\Microsoft Print to PDF", L(2030, 11, 2, 14, 30), {
        "Name": (REG_SZ, "Microsoft Print to PDF"), "Port": (REG_SZ, "PORTPROMPT:"), "Printer Driver": (REG_SZ, "Microsoft Print To PDF")}),
    (f"{CS}\\Control\\Print\\Monitors\\Standard TCP/IP Port\\Ports\\IP_192.168.66.40", L(2031, 1, 12, 16), {
        "HostName": (REG_SZ, "192.168.66.40"), "IPAddress": (REG_SZ, "192.168.66.40"), "PortNumber": (REG_DWORD, 9100)}),
    (f"{CS}\\Control\\Print\\Monitors\\Standard TCP/IP Port\\Ports\\IP_10.20.3.50", L(2031, 2, 20, 9, 5), {
        "HostName": (REG_SZ, "10.20.3.50"), "IPAddress": (REG_SZ, "10.20.3.50"), "PortNumber": (REG_DWORD, 9100)}),
    # Background Activity Moderator (last execution per user)
    (f"{CS}\\Services\\bam\\State\\UserSettings\\{SID}", L(2031, 3, 14, 10, 22, 7), {
        "\\Device\\HarddiskVolume3\\Users\\mvoss\\Desktop\\Tor Browser\\Browser\\firefox.exe": (REG_BINARY, struct.pack("<QQQ", ft(L(2031, 3, 13, 23, 59, 2)), 0, 0)),
        "\\Device\\HarddiskVolume3\\Users\\mvoss\\AppData\\Local\\NeonChat\\NeonChat.exe": (REG_BINARY, struct.pack("<QQQ", ft(L(2031, 3, 14, 3, 44, 18)), 0, 0)),
        "\\Device\\HarddiskVolume3\\Program Files\\Mozilla Thunderbird\\thunderbird.exe": (REG_BINARY, struct.pack("<QQQ", ft(L(2031, 3, 14, 11, 31, 2)), 0, 0)),
        "\\Device\\HarddiskVolume3\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe": (REG_BINARY, struct.pack("<QQQ", ft(L(2031, 3, 14, 10, 19, 40)), 0, 0)),
        "\\Device\\HarddiskVolume5\\pluck_update_2031.exe": (REG_BINARY, struct.pack("<QQQ", ft(L(2031, 3, 12, 22, 3, 55)), 0, 0)),
        "\\Device\\HarddiskVolume3\\Program Files\\CCleaner\\CCleaner64.exe": (REG_BINARY, struct.pack("<QQQ", ft(L(2031, 3, 14, 10, 22, 7)), 0, 0)),
        "\\Device\\HarddiskVolume3\\Windows\\System32\\mstsc.exe": (REG_BINARY, struct.pack("<QQQ", ft(L(2031, 3, 10, 17, 58, 30)), 0, 0)),
    }),
]

# ---------------------------------------------------------------- SOFTWARE
def uninst(name, ver, pub, date, loc):
    return (f"Microsoft\\Windows\\CurrentVersion\\Uninstall\\{name}", L(int(date[:4]), int(date[4:6]), int(date[6:]), 12), {
        "DisplayName": (REG_SZ, name), "DisplayVersion": (REG_SZ, ver), "Publisher": (REG_SZ, pub),
        "InstallDate": (REG_SZ, date), "InstallLocation": (REG_SZ, loc)})


def netprof(guid, name, created, last, nametype=71, cat=0):
    return (f"Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles\\{guid}", last, {
        "ProfileName": (REG_SZ, name), "Description": (REG_SZ, name), "Managed": (REG_DWORD, 0),
        "Category": (REG_DWORD, cat), "DateCreated": (REG_BINARY, systime(created)),
        "DateLastConnected": (REG_BINARY, systime(last)), "NameType": (REG_DWORD, nametype)})


def netsig(guid, name, mac):
    return (f"Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged\\{uuid.uuid5(uuid.NAMESPACE_DNS, name).hex.upper()}", None, {
        "ProfileGuid": (REG_SZ, guid), "Description": (REG_SZ, name), "FirstNetwork": (REG_SZ, name),
        "DefaultGatewayMac": (REG_BINARY, bytes.fromhex(mac))})


software = [
    ("Microsoft\\Windows NT\\CurrentVersion", L(2031, 3, 1, 3), {
        "ProductName": (REG_SZ, "Windows 10 Pro"), "EditionID": (REG_SZ, "Professional"), "CurrentBuild": (REG_SZ, "19045"),
        "DisplayVersion": (REG_SZ, "22H2"), "RegisteredOwner": (REG_SZ, FULLNAME), "RegisteredOrganization": (REG_SZ, "Arcadia Grid Corp"),
        "InstallDate": (REG_DWORD, int((L(2030, 11, 2, 14, 7, 31) - hive.datetime.datetime(1970, 1, 1)).total_seconds())),
        "SystemRoot": (REG_SZ, "C:\\Windows"), "ProductId": (REG_SZ, "00330-80000-00000-AA2031")}),
    (f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{SID}", L(2030, 11, 2, 14, 20), {
        "ProfileImagePath": (REG_EXPAND_SZ, f"C:\\Users\\{USER}"), "Flags": (REG_DWORD, 0), "State": (REG_DWORD, 0)}),
    ("Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18", L(2030, 11, 2, 14), {
        "ProfileImagePath": (REG_EXPAND_SZ, "%systemroot%\\system32\\config\\systemprofile")}),
    uninst("Mozilla Firefox (x64 en-US)", "141.0", "Mozilla", "20301103", "C:\\Program Files\\Mozilla Firefox"),
    uninst("Mozilla Thunderbird (x64 en-US)", "140.2", "Mozilla", "20301103", "C:\\Program Files\\Mozilla Thunderbird"),
    uninst("NeonChat 3.2", "3.2.11", "Neon Labs Collective", "20310210", f"C:\\Users\\{USER}\\AppData\\Local\\NeonChat"),
    uninst("NeonSync Wallet", "1.9.0", "NeonSync OÜ", "20310301", f"C:\\Users\\{USER}\\AppData\\Roaming\\NeonSync"),
    uninst("Wireshark 4.6.1 x64", "4.6.1", "The Wireshark developer community", "20301120", "C:\\Program Files\\Wireshark"),
    uninst("HxD Hex Editor 2.5", "2.5.0.0", "Maël Hörz", "20310218", "C:\\Program Files\\HxD"),
    uninst("Python 3.12.4 (64-bit)", "3.12.4150.0", "Python Software Foundation", "20301205", f"C:\\Users\\{USER}\\AppData\\Local\\Programs\\Python\\Python312"),
    uninst("CCleaner", "7.02", "Piriform Software", "20310314", "C:\\Program Files\\CCleaner"),
    uninst("Synthesia Studio 5", "5.4", "Analog Dreams", "20301218", "C:\\Program Files\\Synthesia Studio"),
    netprof("{7A3D5E11-0B2C-4C21-9F3A-6E2B1C0D9A01}", "VossHome_5G", L(2030, 11, 2, 14, 25), L(2031, 3, 14, 23, 41, 3)),
    netprof("{1C9E44B0-77AA-4E7B-8D02-AB51F3C2E002}", "ARCADIA-CORP", L(2030, 11, 9, 7, 50), L(2031, 3, 13, 21, 40, 12), cat=2),
    netprof("{E5F0A2D3-9C81-47B6-B3E4-0D7F6A21C003}", "RamenNebula_Guest", L(2031, 3, 8, 20, 52, 40), L(2031, 3, 8, 20, 52, 40)),
    netprof("{3B6D9F70-2E14-4A8C-AF55-71C0E8D4B004}", "k1ra_hotspot", L(2031, 3, 8, 21, 31, 5), L(2031, 3, 8, 22, 47, 19)),
    netsig("{7A3D5E11-0B2C-4C21-9F3A-6E2B1C0D9A01}", "VossHome_5G", "a4cd6a1f2b77"),
    netsig("{1C9E44B0-77AA-4E7B-8D02-AB51F3C2E002}", "ARCADIA-CORP", "00163eaa0201"),
    netsig("{E5F0A2D3-9C81-47B6-B3E4-0D7F6A21C003}", "RamenNebula_Guest", "b827eb4c11f0"),
    netsig("{3B6D9F70-2E14-4A8C-AF55-71C0E8D4B004}", "k1ra_hotspot", "da7a5ec70f42"),
]

# ---------------------------------------------------------------- NTUSER.DAT
def rot13(s):
    return codecs.encode(s, "rot13")


def ua(count, focus, focus_ms, last):
    b = bytearray(72)
    struct.pack_into("<IIII", b, 0, 0, count, focus, focus_ms)
    struct.pack_into("<Q", b, 60, ft(last))
    return bytes(b)


UA = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"
F_DESK = "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"   # KNOWNFOLDERID Desktop
F_PF = "{6D809377-6AF0-444B-8957-A3773F02200E}"     # ProgramFilesX64
F_SYS = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}"    # System32
ua_values = {
    rot13(f"{F_DESK}\\Tor Browser\\Browser\\firefox.exe"): (REG_BINARY, ua(37, 41, 18_420_000, L(2031, 3, 13, 23, 59, 2))),
    rot13(f"C:\\Users\\{USER}\\AppData\\Local\\NeonChat\\NeonChat.exe"): (REG_BINARY, ua(58, 77, 9_880_000, L(2031, 3, 14, 3, 44, 18))),
    rot13(f"{F_PF}\\Mozilla Thunderbird\\thunderbird.exe"): (REG_BINARY, ua(44, 60, 7_120_000, L(2031, 3, 14, 11, 31, 2))),
    rot13("E:\\pluck_update_2031.exe"): (REG_BINARY, ua(1, 0, 0, L(2031, 3, 12, 22, 3, 55))),
    rot13(f"{F_SYS}\\WindowsPowerShell\\v1.0\\powershell.exe"): (REG_BINARY, ua(9, 12, 1_400_000, L(2031, 3, 14, 10, 19, 40))),
    rot13(f"{F_SYS}\\mstsc.exe"): (REG_BINARY, ua(6, 8, 3_300_000, L(2031, 3, 10, 17, 58, 30))),
    rot13(f"{F_PF}\\CCleaner\\CCleaner64.exe"): (REG_BINARY, ua(1, 2, 240_000, L(2031, 3, 14, 10, 22, 7))),
    rot13(f"{F_PF}\\HxD\\HxD.exe"): (REG_BINARY, ua(3, 4, 900_000, L(2031, 3, 12, 22, 10, 40))),
    rot13(f"{F_PF}\\Synthesia Studio\\Synthesia.exe"): (REG_BINARY, ua(112, 140, 88_000_000, L(2031, 3, 14, 23, 20, 0))),
}


def mru_list(items):
    vals = {str(i): (REG_BINARY, (s + "\0").encode("utf-16-le")) for i, s in enumerate(items)}
    vals["MRUListEx"] = (REG_BINARY, b"".join(struct.pack("<I", i) for i in range(len(items))) + b"\xff\xff\xff\xff")
    return vals


def recentdocs(names):
    vals = {}
    for i, n in enumerate(names):
        vals[str(i)] = (REG_BINARY, (n + "\0").encode("utf-16-le") + b"\x5e\x00\x32\x00" + n.encode("ascii", "ignore") + b"\0")
    vals["MRUListEx"] = (REG_BINARY, b"".join(struct.pack("<I", i) for i in range(len(names))) + b"\xff\xff\xff\xff")
    return vals


ntuser = [
    (UA, L(2031, 3, 14, 23, 20), ua_values),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Run", L(2031, 3, 1, 18, 2), {
        "NeonSync": (REG_SZ, f"\"C:\\Users\\{USER}\\AppData\\Roaming\\NeonSync\\neonsync.exe\" --tray"),
        "NeonChat": (REG_SZ, f"\"C:\\Users\\{USER}\\AppData\\Local\\NeonChat\\NeonChat.exe\" --minimized")}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery", L(2031, 3, 14, 10, 14, 2),
     mru_list(["kira", "pluck", "setpoints", "invoice synapse", "wallet"])),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", L(2031, 3, 12, 21, 49, 30), {
        "url1": (REG_SZ, "E:\\"), "url2": (REG_SZ, "\\\\10.20.3.15\\hmi_share\\Unit2\\setpoints"),
        "url3": (REG_SZ, f"C:\\Users\\{USER}\\Downloads\\pluck_update_2031"), "url4": (REG_SZ, "C:\\Windows\\System32\\drivers\\etc")}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", L(2031, 3, 14, 10, 19, 38), {
        "a": (REG_SZ, "powershell -ep bypass\\1"), "b": (REG_SZ, "mstsc /v:10.20.3.15\\1"), "c": (REG_SZ, "notepad C:\\Windows\\System32\\drivers\\etc\\hosts\\1"),
        "d": (REG_SZ, "cmd\\1"), "MRUList": (REG_SZ, "adcb")}),
    (f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\{VOLGUID}", L(2031, 3, 13, 21, 58, 41), {"_LabelFromReg": (REG_SZ, "NEONDROP")}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##10.20.3.15#hmi_share", L(2031, 3, 10, 18, 4, 11), {"_LabelFromReg": (REG_SZ, "hmi_share")}),
    ("Software\\Microsoft\\Terminal Server Client\\Default", L(2031, 3, 10, 17, 58, 30), {"MRU0": (REG_SZ, "10.20.3.15"), "MRU1": (REG_SZ, "helion-jmp-02.arcadia.local")}),
    ("Software\\Microsoft\\Terminal Server Client\\Servers\\10.20.3.15", L(2031, 3, 10, 17, 58, 31), {"UsernameHint": (REG_SZ, "ARCADIA\\jokafor")}),
    ("Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", L(2031, 3, 10, 18, 20, 2), {
        "Device": (REG_SZ, "HP LaserJet Pro M404dn (Home),winspool,Ne01:")}),
    ("Software\\Microsoft\\Windows NT\\CurrentVersion\\Devices", L(2031, 3, 10, 18, 20, 2), {
        "HP LaserJet Pro M404dn (Home)": (REG_SZ, "winspool,Ne01:"), "Arcadia-L3-SecurePrint (Bldg C)": (REG_SZ, "winspool,Ne02:"),
        "Microsoft Print to PDF": (REG_SZ, "winspool,Ne00:")}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", L(2031, 3, 14, 10, 13, 50),
     recentdocs(["kira_instructions.txt", "Helion3_U2_RCS_PumpSetpoints.pdf", "payload_notes.md", "pluck_update_2031.zip", "Synapse_Invoice_SH-2031-0217.pdf", "letter_to_tobias.txt"])),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.pdf", L(2031, 3, 10, 18, 21, 12),
     recentdocs(["Helion3_U2_RCS_PumpSetpoints.pdf", "Synapse_Invoice_SH-2031-0217.pdf"])),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.txt", L(2031, 3, 14, 10, 13, 50),
     recentdocs(["kira_instructions.txt", "letter_to_tobias.txt"])),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.md", L(2031, 3, 12, 22, 31, 4), recentdocs(["payload_notes.md"])),
    ("Software\\NeonLabs\\NeonChat", L(2031, 3, 14, 3, 44, 18), {
        "Handle": (REG_SZ, "@v0ss_synth"), "LastPeer": (REG_SZ, "@kira_null"), "DbPath": (REG_SZ, f"C:\\Users\\{USER}\\AppData\\Roaming\\NeonChat\\neonchat.db")}),
    ("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", L(2031, 3, 8, 21, 31), {"ProxyEnable": (REG_DWORD, 0)}),
    ("Environment", L(2030, 11, 2, 14, 20), {"TEMP": (REG_EXPAND_SZ, "%USERPROFILE%\\AppData\\Local\\Temp")}),
]

hive.build(f"{OUT}\\SYSTEM", system)
hive.build(f"{OUT}\\SOFTWARE", software)
hive.build(f"{OUT}\\NTUSER.DAT", ntuser)
print("hives ok")
