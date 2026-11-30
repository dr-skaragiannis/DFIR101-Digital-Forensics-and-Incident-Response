"""Shared constants for the FIVE/NINE training scenario (fan-made, inspired by the TV series Mr. Robot).
All accounts, domains, IPs, serials, wallets and documents are fictional."""
import datetime as _dt

TZ_OFFSET = _dt.timedelta(hours=-4)         # New York, EDT (UTC-4) for the whole scenario window (Apr-May 2015)


def L(y, mo, d, h=0, mi=0, s=0):
    """Local wall-clock time (EDT) -> naive UTC datetime."""
    return _dt.datetime(y, mo, d, h, mi, s) - TZ_OFFSET


def local(utc):
    return utc + TZ_OFFSET


USER = "elliot"
FULLNAME = "Elliot Alderson"
SID = "S-1-5-21-1137105526-2015050900-3721183344-1001"
COMPUTER = "FSOC-ARCADE-02"
HOME = f"Users/{USER}"

MAIL = "e.alderson@cypherbox.net"          # personal mailbox (Thunderbird)
WORK = "ealderson@allsafe.com"
GIDEON = "gideon.goddard@allsafe.com"
ANGELA = "angela.moss@allsafe.com"
OLLIE = "ollie.parker@allsafe.com"
TYRELL = "tyrell.wellick@e-corp-usa.com"
KRISTA = "office@kristagordon-lcsw.net"
DARLENE = "d0lores.h4ze@cypherbox.net"
DOM = "ddipierro@fbi.gov"

IRC_NET = "irc.fsoc.onion"

# USB devices
SD_READER_SN = "000000001536"              # Transcend RDF5 reader (micro-SD for the Raspberry Pi)
SD_LABEL = "STLMTN"
KINGSTON_SN = "001CC0EC3460B941C7A10E3F"   # personal stick ("ROBOT")
PHONE_SN = "LGH81120150509"                 # LG Android phone (MTP)

COLBY_IP = "198.51.100.84"                 # IP Elliot planted into the server log (Terry Colby)
ORIG_IP = "203.0.113.22"                   # real fsociety egress IP (in the original, deleted note)

# GPS (decimal degrees) - real public places
GPS_ARCADE = (40.57523, -73.98052)         # Surf Ave & Bowery, Coney Island
GPS_WONDER = (40.57414, -73.97866)         # Wonder Wheel
GPS_APT = (40.71435, -73.98965)            # Lower East Side (fictional apartment)
GPS_STEEL = (40.75780, -73.96780)          # "Steel Mountain" (fictional facility, Midtown East)
GPS_ALLSAFE = (40.70500, -74.01070)        # Financial District

ARCHIVE_PW = "WonderWheel1920"             # ARG: ride next to the arcade + year it first opened (internet search)
EPISODE_FILE = "eps1.4_3xpl0its.wmv"       # ARG: real S1E5 title (Steel Mountain episode)
