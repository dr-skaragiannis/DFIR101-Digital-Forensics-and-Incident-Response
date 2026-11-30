"""Shared constants for the HELION-3 / GLASSWING training scenario (fictional)."""
import datetime as _dt

TZ_OFFSET = _dt.timedelta(hours=1)          # Neo-Kessel Standard Time = UTC+1 (no DST before 30 Mar)


def L(y, mo, d, h=0, mi=0, s=0):
    """Local wall-clock time (UTC+1) -> naive UTC datetime."""
    return _dt.datetime(y, mo, d, h, mi, s) - TZ_OFFSET


def local(utc):
    return utc + TZ_OFFSET


USER = "mvoss"
FULLNAME = "Mara Voss"
SID = "S-1-5-21-3141592653-2718281828-1618033988-1001"
COMPUTER = "VOSS-DECK"
HOME = f"Users/{USER}"

MAIL_WORK = "mara.voss@arcadia-grid.cyb"
MAIL_PERSONAL = "m.voss@lumen.cyb"
KIRA = "kira.null@nullsector.cyb"
ROOK = "rook.fixer@blackline.cyb"
TOBIAS = "tobi.voss@lumen.cyb"
CLINIC = "billing@synapsehealth.cyb"
HALDEN = "dmitri.halden@arcadia-grid.cyb"
JUN = "jun.okafor@arcadia-grid.cyb"
KUROGANE = "talent@kurogane-dyn.cyb"

WALLET_MARA = "nx1qv0ss8h3k2j5m7p9r4t6w1y3a0"
WALLET_ROOK = "nx1q7rookf9e2k4m0p8w3s6d1z5c"

SANDISK_SN = "4C530001231114117432"
KINGSTON_SN = "60A44C3FAE22EEB0A9D20057"
SAMSUNG_SN = "R58N91KX2ZB"

DROP_URL = "https://drop.nullsector.cyb/f/7QxR2/pluck_update_2031.zip"
C2 = "relay.nullsector.cyb"
CDN = "update.pluck-cdn.cyb"

# GPS (decimal degrees) -- fictional Neo-Kessel locations
GPS_PLANT = (54.1503, 12.0811)
GPS_RAMEN = (54.0897, 12.1316)
GPS_HOME = (54.0921, 12.1032)
