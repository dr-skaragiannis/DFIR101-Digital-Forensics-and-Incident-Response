"""Generate the VOSS-DECK Windows event logs for the HELION-3 scenario."""
import base64, datetime as dt, hashlib, os, sys
import evtx
from story import *

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
D = dt.timedelta

G_EVTLOG = "{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}"
G_SEC = "{54849625-5478-4994-a5ba-3e3b0328c30d}"
G_KGEN = "{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}"
G_PNP = "{96f4a050-7e31-453c-88be-9634f4e02139}"
G_RDP = "{28aa95bb-d444-4719-a36f-40462168127e}"
G_PART = "{412bdff2-a8c4-470d-8f33-63fe0d8c20e2}"
G_PS = "{a0c1853b-5c40-4b15-8766-3cf1c58f985a}"
SYS_SID = "S-1-5-18"

# laptop sessions (local time start, local time end)
SESSIONS = [
    (L(2031, 1, 9, 7, 55), L(2031, 1, 9, 8, 40)), (L(2031, 2, 5, 22, 0), L(2031, 2, 6, 0, 30)),
    (L(2031, 2, 9, 21, 30), L(2031, 2, 10, 1, 5)), (L(2031, 2, 14, 20, 45), L(2031, 2, 14, 22, 30)),
    (L(2031, 2, 18, 19, 50), L(2031, 2, 19, 0, 15)), (L(2031, 2, 20, 8, 55), L(2031, 2, 20, 13, 40)),
    (L(2031, 2, 21, 23, 50), L(2031, 2, 22, 0, 30)), (L(2031, 2, 27, 18, 0), L(2031, 2, 27, 19, 50)),
    (L(2031, 3, 1, 11, 45), L(2031, 3, 1, 13, 20)), (L(2031, 3, 3, 6, 55), L(2031, 3, 3, 7, 10)),
    (L(2031, 3, 6, 22, 30), L(2031, 3, 6, 23, 45)), (L(2031, 3, 8, 20, 40), L(2031, 3, 8, 23, 55)),
    (L(2031, 3, 10, 17, 50), L(2031, 3, 10, 18, 40)), (L(2031, 3, 11, 8, 10), L(2031, 3, 11, 8, 40)),
    (L(2031, 3, 12, 21, 15), L(2031, 3, 12, 23, 45)), (L(2031, 3, 13, 21, 30), L(2031, 3, 15, 0, 12, 44)),
]

sysev, secev, rdpev, partev, psev = [], [], [], [], []


def E(provider, eid, channel, data, **kw):
    d = {"provider": provider, "id": eid, "channel": channel, "data": data}
    d.update(kw)
    return d


# ---------------------------------------------------------------- System: boots, shutdowns, uptime
for start, end in SESSIONS:
    sysev.append((start, E("Microsoft-Windows-Kernel-General", 12, "System",
                          [("MajorVersion", "10"), ("MinorVersion", "0"), ("BuildVersion", "19045"), ("QfeVersion", "4170"),
                           ("ServiceVersion", "0"), ("BootMode", "0"), ("StartTime", (start - D(seconds=8)).strftime("%Y-%m-%dT%H:%M:%S.5000000Z"))],
                          guid=G_KGEN, level=4, task=0, keywords="0x8000000000000080", pid=4, tid=8, user=SYS_SID)))
    sysev.append((start + D(seconds=31), E("EventLog", 6005, "System", [], qualifiers=32768, pid=0, tid=0)))
    sysev.append((start + D(seconds=31), E("EventLog", 6009, "System",
                                           [("", "10.00."), ("", "19045"), ("", "Multiprocessor Free"), ("", "0")], qualifiers=32768, pid=0, tid=0)))
    noon = start.replace(hour=11, minute=0, second=0)               # 12:00 local = 11:00 UTC
    for k in range(3):
        n = noon + D(days=k)
        if start < n < end:
            up = int((n - start).total_seconds())
            sysev.append((n, E("EventLog", 6013, "System",
                               [("", ""), ("", ""), ("", ""), ("", ""), ("", str(up)), ("", "60"), ("", "60 W. Europe Standard Time")],
                               qualifiers=32768, pid=0, tid=0)))
    sysev.append((end - D(seconds=3), E("EventLog", 6006, "System", [("", ""), ("", "")], qualifiers=32768, pid=0, tid=0)))
    sysev.append((end - D(seconds=1), E("Microsoft-Windows-Kernel-General", 13, "System",
                                        [("StopTime", end.strftime("%Y-%m-%dT%H:%M:%S.1000000Z"))], guid=G_KGEN, pid=4, tid=12, user=SYS_SID)))

# USB driver installs (UserPnp 20001)
for when, inst, drv in [
    (L(2031, 1, 9, 8, 2, 17), f"USBSTOR\\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_PMAP\\{KINGSTON_SN}&0", "disk.inf"),
    (L(2031, 3, 8, 23, 50, 2), f"USB\\VID_04E8&PID_6860\\{SAMSUNG_SN}", "wpdmtp.inf"),
    (L(2031, 3, 12, 21, 47, 5), f"USBSTOR\\DISK&VEN_SANDISK&PROD_CRUZER_BLADE&REV_1.00\\{SANDISK_SN}&0", "disk.inf")]:
    sysev.append((when, E("Microsoft-Windows-UserPnp", 20001, "System",
                          [("DriverName", drv), ("DriverVersion", "10.0.19041.1"), ("DriverProvider", "Microsoft"),
                           ("DeviceInstanceID", inst), ("SetupClass", "{4d36e967-e325-11ce-bfc1-08002be10318}"),
                           ("RebootOption", "false"), ("UpgradeDevice", "false"), ("IsDriverOEM", "false"), ("InstallStatus", "0")],
                          guid=G_PNP, pid=1180, tid=2216, user=SYS_SID)))

# "Windows PowerShell" log cleared (Eventlog 104) -- the Security clear shows up as 1102 in Security
sysev.append((L(2031, 3, 14, 10, 19, 52), E("Microsoft-Windows-Eventlog", 104, "System",
                                           [("SubjectUserName", USER), ("SubjectDomainName", COMPUTER), ("Channel", "Windows PowerShell"), ("BackupPath", "")],
                                           guid=G_EVTLOG, pid=1408, tid=6712, task=104, user=SID)))

# ---------------------------------------------------------------- Security: only what survived the clear
LOGON = "0x3E7"
def logon(when, ltype, lid, proc="C:\\Windows\\System32\\svchost.exe"):
    return (when, E("Microsoft-Windows-Security-Auditing", 4624, "Security",
                    [("SubjectUserSid", "S-1-5-18"), ("SubjectUserName", COMPUTER + "$"), ("SubjectDomainName", "WORKGROUP"),
                     ("SubjectLogonId", LOGON), ("TargetUserSid", SID), ("TargetUserName", USER), ("TargetDomainName", COMPUTER),
                     ("TargetLogonId", lid), ("LogonType", str(ltype)), ("LogonProcessName", "User32"),
                     ("AuthenticationPackageName", "Negotiate"), ("WorkstationName", COMPUTER), ("LogonGuid", "{00000000-0000-0000-0000-000000000000}"),
                     ("TransmittedServices", "-"), ("LmPackageName", "-"), ("KeyLength", "0"), ("ProcessId", "0x6f4"), ("ProcessName", proc),
                     ("IpAddress", "127.0.0.1"), ("IpPort", "0"), ("ImpersonationLevel", "%%1833"), ("RestrictedAdminMode", "-"),
                     ("TargetOutboundUserName", "-"), ("TargetOutboundDomainName", "-"), ("VirtualAccount", "%%1843"),
                     ("TargetLinkedLogonId", "0x0"), ("ElevatedToken", "%%1842")],
                    guid=G_SEC, version=2, task=12544, keywords="0x8020000000000000", pid=812, tid=4420, level=0))


secev.append((L(2031, 3, 14, 10, 19, 50), E("Microsoft-Windows-Eventlog", 1102, "Security",
                                           [("SubjectUserSid", SID), ("SubjectUserName", USER), ("SubjectDomainName", COMPUTER), ("SubjectLogonId", "0x2B4C91")],
                                           guid=G_EVTLOG, task=104, opcode=0, keywords="0x4020000000000000", pid=1408, tid=6712, level=4)))
secev.append(logon(L(2031, 3, 14, 11, 58, 3), 7, "0x9F31A2"))
secev.append((L(2031, 3, 14, 12, 40, 11), E("Microsoft-Windows-Security-Auditing", 4634, "Security",
                                           [("TargetUserSid", SID), ("TargetUserName", USER), ("TargetDomainName", COMPUTER),
                                            ("TargetLogonId", "0x9F31A2"), ("LogonType", "7")], guid=G_SEC, task=12545, keywords="0x8020000000000000", pid=812, tid=980, level=0)))
secev.append(logon(L(2031, 3, 14, 23, 18, 40), 7, "0xA04C17"))
secev.append((L(2031, 3, 15, 0, 12, 30), E("Microsoft-Windows-Security-Auditing", 4647, "Security",
                                          [("TargetUserSid", SID), ("TargetUserName", USER), ("TargetDomainName", COMPUTER), ("TargetLogonId", "0x2B4C91")],
                                          guid=G_SEC, task=12545, keywords="0x8020000000000000", pid=812, tid=4420, level=0)))

# ---------------------------------------------------------------- RDP client (not cleared!)
def rdp(when, eid, data, tid=7520):
    return (when, E("Microsoft-Windows-TerminalServices-ClientActiveXCore", eid, "Microsoft-Windows-TerminalServices-RDPClient/Operational",
                    data, guid=G_RDP, task=101, opcode=10, keywords="0x4000000000000000", pid=11280, tid=tid, user=SID))


user_hash = base64.b64encode(hashlib.sha256("ARCADIA\\jokafor".encode("utf-16-le")).digest()).decode()
own_hash = base64.b64encode(hashlib.sha256("ARCADIA\\mvoss".encode("utf-16-le")).digest()).decode()
rdpev += [
    rdp(L(2031, 2, 20, 9, 12, 4), 1024, [("Name", "Server Name"), ("Value", "helion-jmp-02.arcadia.local"), ("CustomLevel", "Info")]),
    rdp(L(2031, 2, 20, 9, 12, 9), 1029, [("TraceMessage", own_hash + "-")]),
    rdp(L(2031, 2, 20, 9, 47, 33), 1026, [("Name", "Disconnect Reason"), ("Value", "1"), ("CustomLevel", "Info")]),
    rdp(L(2031, 3, 10, 17, 58, 31), 1024, [("Name", "Server Name"), ("Value", "10.20.3.15"), ("CustomLevel", "Info")]),
    rdp(L(2031, 3, 10, 17, 58, 36), 1029, [("TraceMessage", user_hash + "-")]),
    rdp(L(2031, 3, 10, 17, 58, 41), 1027, [("DomainName", "ARCADIA"), ("SessionId", "3")]),
    rdp(L(2031, 3, 10, 18, 26, 2), 1026, [("Name", "Disconnect Reason"), ("Value", "12"), ("CustomLevel", "Info")]),
]

# ---------------------------------------------------------------- Partition/Diagnostic 1006 (USB)
def part(when, mfr, model, rev, sn, cap, vid, pid_):
    return (when, E("Microsoft-Windows-Partition", 1006, "Microsoft-Windows-Partition/Diagnostic",
                    [("Version", "7"), ("DiskNumber", "1"), ("Flags", "0x0"), ("Characteristics", "0x0"), ("IsSystemDisk", "false"),
                     ("IsBootDisk", "false"), ("IsCrashdumpDisk", "false"), ("IsPagefileDisk", "false"), ("IsHibernationDisk", "false"),
                     ("BusType", "7"), ("Manufacturer", mfr), ("Model", model), ("Revision", rev), ("SerialNumber", sn),
                     ("Location", ""), ("ParentId", f"USB\\VID_{vid}&PID_{pid_}\\{sn}"), ("Capacity", str(cap)),
                     ("PartitionStyle", "0" if cap else ""), ("PartitionCount", "1" if cap else "0")],
                    guid=G_PART, task=0, keywords="0x8000000000000000", pid=4, tid=400, user=SYS_SID))


SD_CAP = 16_008_609_792
partev += [
    part(L(2031, 1, 9, 8, 2, 11), "Kingston", "DataTraveler 3.0", "PMAP", KINGSTON_SN, 31_037_849_600, "0951", "1666"),
    part(L(2031, 1, 9, 8, 33, 40), "Kingston", "DataTraveler 3.0", "PMAP", KINGSTON_SN, 0, "0951", "1666"),
    part(L(2031, 3, 11, 8, 15, 0), "Kingston", "DataTraveler 3.0", "PMAP", KINGSTON_SN, 31_037_849_600, "0951", "1666"),
    part(L(2031, 3, 11, 8, 31, 22), "Kingston", "DataTraveler 3.0", "PMAP", KINGSTON_SN, 0, "0951", "1666"),
    part(L(2031, 3, 12, 21, 47, 3), "SanDisk", "Cruzer Blade", "1.00", SANDISK_SN, SD_CAP, "0781", "5567"),
    part(L(2031, 3, 12, 22, 44, 50), "SanDisk", "Cruzer Blade", "1.00", SANDISK_SN, 0, "0781", "5567"),
    part(L(2031, 3, 13, 21, 58, 40), "SanDisk", "Cruzer Blade", "1.00", SANDISK_SN, SD_CAP, "0781", "5567"),
    part(L(2031, 3, 13, 22, 5, 10), "SanDisk", "Cruzer Blade", "1.00", SANDISK_SN, 0, "0781", "5567"),
]

# ---------------------------------------------------------------- PowerShell/Operational (not cleared!)
def ps(when, eid, data, level=4, task=1, opcode=15):
    return (when, E("Microsoft-Windows-PowerShell", eid, "Microsoft-Windows-PowerShell/Operational", data,
                    guid=G_PS, level=level, task=task, opcode=opcode, keywords="0x0", pid=9144, tid=5260, user=SID))


def sb(when, text):
    sid = "{" + hashlib.md5(text.encode()).hexdigest()[:8] + "-2031-4c0d-9e11-" + hashlib.md5(text.encode()).hexdigest()[8:20] + "}"
    return ps(when, 4104, [("MessageNumber", "1"), ("MessageTotal", "1"), ("ScriptBlockText", text), ("ScriptBlockId", sid), ("Path", "")],
              level=5, task=2, opcode=15)


psev += [
    ps(L(2031, 3, 12, 21, 48, 2), 40961, []), ps(L(2031, 3, 12, 21, 48, 3), 53504, [("param1", "9144"), ("param2", "DefaultAppDomain")]),
    sb(L(2031, 3, 12, 21, 50, 14), "Get-FileHash .\\Downloads\\pluck_update_2031\\pluck_update_2031.exe -Algorithm SHA256"),
    sb(L(2031, 3, 12, 21, 52, 40), "Set-Volume -DriveLetter E -NewFileSystemLabel NEONDROP"),
    sb(L(2031, 3, 12, 21, 55, 2), "Test-NetConnection relay.nullsector.cyb -Port 8443"),
    ps(L(2031, 3, 14, 10, 19, 20), 40961, []),
    sb(L(2031, 3, 14, 10, 19, 31), "Remove-Item .\\Downloads\\Helion3_U2_RCS_PumpSetpoints.pdf -Force"),
    sb(L(2031, 3, 14, 10, 19, 49), "wevtutil cl Security"),
    sb(L(2031, 3, 14, 10, 19, 51), "wevtutil cl \"Windows PowerShell\""),
    sb(L(2031, 3, 14, 10, 19, 58), "Get-PSReadLineOption | Select HistorySavePath"),
]
for e in psev:
    if e[1]["id"] == 4104:
        e[1]["level"] = 3                               # Warning: suspicious script block auto-logged

LOGS = "Windows/System32/winevt/Logs"
files = {
    "System.evtx": sysev, "Security.evtx": secev, "Windows PowerShell.evtx": [],
    "Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx": rdpev,
    "Microsoft-Windows-Partition%4Diagnostic.evtx": partev,
    "Microsoft-Windows-PowerShell%4Operational.evtx": psev,
}
REUSE = {"System.evtx": True}
for name, events in files.items():
    evtx.ED_REUSE = REUSE.get(name, os.environ.get("ED_REUSE_DEFAULT", "0") == "1")
    evtx.write(os.path.join(OUT, name), events)
    print(f"{name}: {len(events)} events")
