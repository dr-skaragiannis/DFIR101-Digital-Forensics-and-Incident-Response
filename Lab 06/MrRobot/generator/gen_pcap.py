"""Build EV02: packet capture from the fsociety arcade uplink (SPAN on LAN side), 2015-05-09 20:30-22:40 EDT.
All public addresses are RFC 5737 documentation ranges; all content is fictional."""
import base64, datetime as dt, os, random, struct, subprocess, sys, tempfile
from scapy.all import (ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap)
from scapy.layers.ntp import NTP

OUT = sys.argv[1]
rnd = random.Random(509)
EDT = dt.timedelta(hours=-4)
T = lambda h, m, s=0.0: (dt.datetime(2015, 5, 9, h, m) + dt.timedelta(seconds=s) - EDT - dt.datetime(1970, 1, 1)).total_seconds()

GW_MAC, GW = "b8:27:eb:05:09:ff", "10.0.42.1"            # Raspberry Pi router "funsociety"
EA_MAC, EA = "b8:ac:6f:50:95:09", "10.0.42.17"           # FSOC-ARCADE-02 (Elliot)
DA_MAC, DA = "a4:5e:60:d0:10:05", "10.0.42.23"           # Darlene's MacBook
MO_MAC, MO = "74:d4:35:31:31:31", "10.0.42.31"           # MOBLEY-PC (Gigabyte desktop, Win 7, Chrome)
PH_MAC, PH = "10:68:3f:5a:1e:05", "10.0.42.40"           # Elliot's Nexus 5 (LGE, Android 5.1)
PUBLIC = "203.0.113.22"
HOSTS = {"www.msftncsi.com": "198.51.100.150", "checkip.dyndns.org": "198.51.100.10", "mail.cypherbox.net": "198.51.100.25",
         "irc.fsoc-relay.net": "203.0.113.66", "relay.smny1-hvac.net": "203.0.113.50", "cdn.d4rkarmy.biz": "192.0.2.77",
         "vpn.e-corp-usa.com": "192.0.2.80", "www.google.com": "198.51.100.99", "ctldl.windowsupdate.com": "198.51.100.160"}
MAC_OF = {EA: EA_MAC, DA: DA_MAC, MO: MO_MAC, PH: PH_MAC, GW: GW_MAC}
TTL_OF = {EA: 128, MO: 128, DA: 64, PH: 64}
pkts = []


def emit(p, t):
    p.time = t
    pkts.append(p)


def l2(src, dst):
    return Ether(src=MAC_OF.get(src, GW_MAC), dst=MAC_OF.get(dst, GW_MAC))


class TCPConn:
    def __init__(self, cli, srv, dport, t, sport=None, mss=1460, sttl=52):
        self.c, self.s, self.dp, self.sttl = cli, srv, dport, sttl
        self.sp = sport or rnd.randint(49200, 65000)
        self.cseq, self.sseq, self.t, self.mss = rnd.getrandbits(32), rnd.getrandbits(32), t, mss
        self.ipid = rnd.randint(1000, 30000)

    def _pkt(self, frm_cli, flags, payload=b""):
        self.ipid += 1
        if frm_cli:
            ip = IP(src=self.c, dst=self.s, ttl=TTL_OF.get(self.c, 128), id=self.ipid)
            tcp = TCP(sport=self.sp, dport=self.dp, flags=flags, seq=self.cseq, ack=self.sseq if "A" in flags else 0, window=64240)
        else:
            ip = IP(src=self.s, dst=self.c, ttl=self.sttl, id=self.ipid)
            tcp = TCP(sport=self.dp, dport=self.sp, flags=flags, seq=self.sseq, ack=self.cseq, window=29200)
        return l2(ip.src, ip.dst) / ip / tcp / (Raw(payload) if payload else b"")

    def tick(self, d=None):
        self.t += d if d is not None else rnd.uniform(0.0004, 0.004)
        return self.t

    def open(self, rtt=0.03):
        p = self._pkt(True, "S"); p[TCP].options = [("MSS", self.mss), ("NOP", None), ("WScale", 8), ("NOP", None), ("NOP", None), ("SAckOK", b"")]
        emit(p, self.tick(0)); self.cseq += 1
        p = self._pkt(False, "SA"); p[TCP].ack = self.cseq; p[TCP].options = [("MSS", 1400), ("NOP", None), ("NOP", None), ("SAckOK", b""), ("NOP", None), ("WScale", 7)]
        emit(p, self.tick(rtt)); self.sseq += 1
        emit(self._pkt(True, "A"), self.tick())
        return self

    def send(self, data, frm_cli=True, rtt=0.03, gap=None):
        if isinstance(data, str):
            data = data.encode()
        self.tick(gap if gap is not None else rnd.uniform(0.001, 0.02))
        segs = [data[i:i + self.mss] for i in range(0, len(data), self.mss)]
        for k, seg in enumerate(segs):
            emit(self._pkt(frm_cli, "PA" if k == len(segs) - 1 else "A", seg), self.tick(0.0002))
            if frm_cli:
                self.cseq += len(seg)
            else:
                self.sseq += len(seg)
            if k % 2 == 1 and k != len(segs) - 1:          # delayed ACK every second segment
                emit(self._pkt(not frm_cli, "A"), self.tick(0.0003))
        emit(self._pkt(not frm_cli, "A"), self.tick(rtt if frm_cli else 0.001))
        return self

    def recv(self, data, rtt=0.03, gap=None):
        return self.send(data, False, rtt, gap if gap is not None else rtt)

    def close(self):
        emit(self._pkt(True, "FA"), self.tick()); self.cseq += 1
        emit(self._pkt(False, "FA"), self.tick(0.03)); self.sseq += 1
        emit(self._pkt(True, "A"), self.tick())


def dns(name, t, qtype="A", answer=None, cli=EA):
    qid = rnd.getrandbits(16)
    sport = rnd.randint(50000, 65000)
    emit(l2(cli, GW) / IP(src=cli, dst=GW, ttl=TTL_OF.get(cli, 64)) / UDP(sport=sport, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype)), t)
    if qtype == "TXT":
        an = DNSRR(rrname=name, type="TXT", ttl=0, rdata=answer)
    else:
        an = DNSRR(rrname=name, type="A", ttl=300, rdata=answer or HOSTS[name])
    emit(l2(GW, cli) / IP(src=GW, dst=cli) / UDP(sport=53, dport=sport) / DNS(id=qid, qr=1, ra=1, rd=1, qd=DNSQR(qname=name, qtype=qtype), an=an), t + rnd.uniform(0.01, 0.04))


def http(t, host, req_lines, body=b"", resp_head="HTTP/1.1 200 OK", resp_hdrs=(), resp_body=b"", method="GET", path="/", ua=None, extra=(), cli=EA):
    if isinstance(resp_body, str):
        resp_body = resp_body.encode()
    if isinstance(body, str):
        body = body.encode()
    c = TCPConn(cli, HOSTS[host], 80 if ":" not in host else 0, t)
    if host == "relay.smny1-hvac.net":
        c.dp = 8080
    c.open()
    hdr = [f"{method} {path} HTTP/1.1", f"Host: {host}" + (":8080" if c.dp == 8080 else "")]
    hdr += [f"User-Agent: {ua}"] if ua else []
    hdr += list(extra) + list(req_lines)
    if body:
        hdr.append(f"Content-Length: {len(body)}")
    c.send(("\r\n".join(hdr) + "\r\n\r\n").encode() + body)
    rh = [resp_head, f"Date: {dt.datetime.utcfromtimestamp(c.t):%a, %d %b %Y %H:%M:%S} GMT"] + list(resp_hdrs) + [f"Content-Length: {len(resp_body)}", "Connection: close"]
    c.recv(("\r\n".join(rh) + "\r\n\r\n").encode() + resp_body)
    c.close()
    return c.t


# ------------------------------------------------------------------ 20:31 DHCP / ARP / NCSI / public IP
xid = 0x0509C0DE
opts_common = [("hostname", b"FSOC-ARCADE-02"), ("vendor_class_id", b"MSFT 5.0"), ("client_id", b"\x01" + bytes.fromhex(EA_MAC.replace(":", "")))]
bo = lambda op, ciaddr="0.0.0.0", yiaddr="0.0.0.0": BOOTP(op=op, xid=xid, chaddr=bytes.fromhex(EA_MAC.replace(":", "")) + bytes(10), ciaddr=ciaddr, yiaddr=yiaddr, flags=0)
emit(Ether(src=EA_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) / bo(1) /
     DHCP(options=[("message-type", "discover")] + opts_common + [("param_req_list", [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252]), "end"]), T(20, 31, 2.104))
srv_opts = [("server_id", GW), ("lease_time", 43200), ("subnet_mask", "255.255.255.0"), ("router", GW), ("name_server", GW), ("domain", b"funsociety.lan"), "end"]
emit(Ether(src=GW_MAC, dst=EA_MAC) / IP(src=GW, dst=EA) / UDP(sport=67, dport=68) / bo(2, yiaddr=EA) / DHCP(options=[("message-type", "offer")] + srv_opts), T(20, 31, 2.118))
emit(Ether(src=EA_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) / bo(1) /
     DHCP(options=[("message-type", "request"), ("requested_addr", EA), ("server_id", GW)] + opts_common + [("client_FQDN", b"\x00\x00\x00FSOC-ARCADE-02"), "end"]), T(20, 31, 2.131))
emit(Ether(src=GW_MAC, dst=EA_MAC) / IP(src=GW, dst=EA) / UDP(sport=67, dport=68) / bo(2, yiaddr=EA) / DHCP(options=[("message-type", "ack")] + srv_opts), T(20, 31, 2.140))
for i, (who, mac) in enumerate(((EA, EA_MAC),)):
    emit(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac, psrc=who, pdst=GW), T(20, 31, 2.2))
    emit(Ether(src=GW_MAC, dst=mac) / ARP(op=2, hwsrc=GW_MAC, psrc=GW, hwdst=mac, pdst=who), T(20, 31, 2.201))
dns("www.msftncsi.com", T(20, 31, 3.0))
http(T(20, 31, 3.1), "www.msftncsi.com", ["Connection: Close"], path="/ncsi.txt", ua="Microsoft NCSI", resp_hdrs=["Content-Type: text/plain"], resp_body="Microsoft NCSI")
dns("ctldl.windowsupdate.com", T(20, 31, 9.4))
http(T(20, 31, 9.5), "ctldl.windowsupdate.com", ["Accept: */*"], path="/msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab?f3c4a0d6e1b2", ua="Microsoft-CryptoAPI/6.3",
     resp_head="HTTP/1.1 304 Not Modified")
dns("checkip.dyndns.org", T(20, 31, 20.0))
http(T(20, 31, 20.1), "checkip.dyndns.org", ["Accept: */*"], ua="curl/7.42.1",
     resp_hdrs=["Content-Type: text/html", "Server: DynDNS-CheckIP/1.0.1"],
     resp_body=f"<html><head><title>Current IP Check</title></head><body>Current IP Address: {PUBLIC}</body></html>\r\n")

def nbns_wpad():
    """Windows broadcasting a NetBIOS name query for WPAD (proxy auto-discovery)."""
    enc = "".join(chr(65 + (b >> 4)) + chr(65 + (b & 15)) for b in b"WPAD".ljust(15) + b"\x00")
    return Raw(struct.pack(">HHHHHH", rnd.getrandbits(16), 0x0110, 1, 0, 0, 0) + b" " + enc.encode() + b"\x00" + struct.pack(">HH", 0x20, 1))


# background LAN noise (mDNS / NBNS / SSDP) from Darlene's and Mobley's machines
for k in range(40):
    t = T(20, 30, 40) + k * 190 + rnd.uniform(0, 30)
    if t > T(22, 12, 20):                       # Darlene and Mobley have left ("everyone off")
        emit(Ether(src=EA_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src=EA, dst="10.0.42.255", ttl=128) / UDP(sport=137, dport=137) /
             nbns_wpad(), t + 77)
        continue
    emit(Ether(src=DA_MAC, dst="01:00:5e:00:00:fb") / IP(src=DA, dst="224.0.0.251", ttl=255) / UDP(sport=5353, dport=5353) /
         DNS(qr=1, aa=1, qd=None, an=DNSRR(rrname="D0L0RES-MBP.local", type="A", ttl=120, rdata=DA)), t)
    emit(Ether(src=MO_MAC, dst="01:00:5e:7f:ff:fa") / IP(src=MO, dst="239.255.255.250", ttl=4) / UDP(sport=rnd.randint(50000, 60000), dport=1900) /
         Raw(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:dial-multiscreen-org:service:dial:1\r\nUSER-AGENT: Google Chrome/42.0.2311.135 Windows\r\n\r\n"), t + 41)
    emit(Ether(src=EA_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src=EA, dst="10.0.42.255", ttl=128) / UDP(sport=137, dport=137) /
         nbns_wpad(), t + 77)

# ------------------------------------------------------------------ 20:33 Tor (TLS to ORPort 9001 / 443, random SNI)
def client_hello(sni):
    rnd_b = bytes(rnd.getrandbits(8) for _ in range(32))
    ciphers = bytes.fromhex("c02bc02fc00ac009c013c014003300390035002f000a00ff")
    ext_sni = struct.pack(">HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni.encode()
    ext = ext_sni + bytes.fromhex("000b000403000102000a000a0008001700190018001600230000000d0020001e060106020603050105020503040104020403030103020303020102020203000f000101")
    body = b"\x03\x03" + rnd_b + b"\x00" + struct.pack(">H", len(ciphers)) + ciphers + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def make_cert(subject_cn, issuer_cn):
    """Self-signed-style RSA cert with Tor-like random www.*.net / www.*.com names."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    nb = dt.datetime(2015, 4, 20 + rnd.randint(0, 8))
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])).public_key(key.public_key())
            .serial_number(rnd.getrandbits(63)).not_valid_before(nb).not_valid_after(nb + dt.timedelta(days=rnd.randint(200, 365)))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def rand_host(tld):
    return "www." + "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(rnd.randint(8, 16))) + tld


def server_hello(cert_der):
    body = b"\x03\x03" + bytes(rnd.getrandbits(8) for _ in range(32)) + b"\x00" + b"\xc0\x2f" + b"\x00" + b"\x00\x05\xff\x01\x00\x01\x00"
    hs = b"\x02" + struct.pack(">I", len(body))[1:] + body
    certs = struct.pack(">I", len(cert_der))[1:] + cert_der
    cbody = struct.pack(">I", len(certs))[1:] + certs
    hs += b"\x0b" + struct.pack(">I", len(cbody))[1:] + cbody
    hs += b"\x0e\x00\x00\x00"                                   # ServerHelloDone
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


def appdata(n):
    out = b""
    while n > 0:                                               # split into <=16 KB TLS records
        k = min(n, 16384); out += b"\x17\x03\x03" + struct.pack(">H", k) + rnd.randbytes(k); n -= k
    return out


TOR = [("192.0.2.101", 9001, "www.k3qz7nvbx2ow.com"), ("198.51.100.201", 443, "www.p4ml2xa6ryk5tjq.net"), ("192.0.2.140", 9001, "www.yvqtnbe6wu.com")]
for i, (ip, port, sni) in enumerate(TOR):
    HOSTS[sni] = ip
    c = TCPConn(EA, ip, port, T(20, 33, 4 + i * 2.5)).open(0.09)
    c.send(client_hello(sni)); c.recv(server_hello(make_cert(rand_host(".net"), rand_host(".com"))), 0.09)
    c.send(b"\x14\x03\x03\x00\x01\x01" + appdata(40)); c.recv(b"\x14\x03\x03\x00\x01\x01" + appdata(40), 0.09)
    for j in range(30 if i == 0 else 8):
        c.send(appdata(rnd.choice((514, 514, 1028, 543))), gap=rnd.uniform(5, 160)); c.recv(appdata(rnd.choice((514, 514, 1028, 1542))), 0.09)
# normal HTTPS for contrast
dns("www.google.com", T(20, 35, 10))
c = TCPConn(EA, HOSTS["www.google.com"], 443, T(20, 35, 10.1)).open(0.012)
c.send(client_hello("www.google.com")); c.recv(server_hello(make_cert("www.google.com", "Google Internet Authority G2")), 0.012); c.send(appdata(560)); c.recv(appdata(1400) + appdata(820), 0.012); c.close()

# ------------------------------------------------------------------ 20:40-22:12 IRC (plaintext, fallback server)
dns("irc.fsoc-relay.net", T(20, 40, 0))
irc = TCPConn(EA, HOSTS["irc.fsoc-relay.net"], 6667, T(20, 40, 0.2)).open(0.04)
S = ":irc.fsoc-relay.net"
irc.send("NICK samsepi0l\r\nUSER sam 0 * :sam\r\n")
irc.recv(f"{S} NOTICE * :*** Looking up your hostname...\r\n{S} 001 samsepi0l :Welcome to the fsoc relay samsepi0l!sam@{PUBLIC}\r\n"
         f"{S} 002 samsepi0l :Your host is irc.fsoc-relay.net, running version ngircd-22\r\n{S} 376 samsepi0l :End of MOTD command\r\n")
irc.send("JOIN #fsociety\r\n", gap=1.2)
irc.recv(f":samsepi0l!sam@{PUBLIC} JOIN :#fsociety\r\n"
         f"{S} 332 samsepi0l #fsociety :day zero 22:00 | s2 ack zip pw = name on the sign of the real arcade at Surf Ave & Bowery, lowercase\r\n"
         f"{S} 333 samsepi0l #fsociety D0loresH4ze 1431216000\r\n{S} 353 samsepi0l = #fsociety :samsepi0l @D0loresH4ze mr_robot trenton mobley romero\r\n"
         f"{S} 366 samsepi0l #fsociety :End of NAMES list.\r\n")
chat = [((20, 41, 30), "D0loresH4ze", "you're late. Pi?"),
        ((20, 42, 2), "samsepi0l", "checking in every 5 min. vault-b at 18C. waiting"),
        ((20, 44, 50), "mr_robot", "DA confirms stage two at the same hour. their ack is on the cdn"),
        ((20, 46, 10), "trenton", "pulling the ack now. pw is in the topic"),
        ((21, 6, 33), "samsepi0l", "sent D the mail. backup stays encrypted"),
        ((21, 31, 2), "romero", "got the ack zip. it's real"),
        ((21, 57, 40), "D0loresH4ze", "two minutes. send the task"),
        ((21, 58, 45), "samsepi0l", "task sent. override at 22:00"),
        ((22, 0, 12), "mobley", "broadcast is out"),
        ((22, 8, 3), "samsepi0l", "vault-b climbing. alarm suppressed"),
        ((22, 11, 40), "D0loresH4ze", "that's it. everyone off. wipe")]
last = irc.t
for (h, m, s), nick, msg in chat:
    t = T(h, m, s)
    while last + 300 < t:                    # server keepalive
        last += 300
        irc.t = last; irc.recv(f"PING :irc.fsoc-relay.net\r\n", gap=0); irc.send("PONG :irc.fsoc-relay.net\r\n")
    irc.t = t
    if nick == "samsepi0l":
        irc.send(f"PRIVMSG #fsociety :{msg}\r\n", gap=0)
    else:
        irc.recv(f":{nick}!{nick.lower()}@fsoc PRIVMSG #fsociety :{msg}\r\n", gap=0)
    last = irc.t
irc.t = T(22, 12, 5); irc.send("QUIT :\r\n", gap=0); irc.recv(f"ERROR :Closing connection: samsepi0l[{PUBLIC}] (Client Quit)\r\n"); irc.close()

# ------------------------------------------------------------------ 20:52 SYN scan of E Corp VPN gateway
dns("vpn.e-corp-usa.com", T(20, 52, 0))
target = HOSTS["vpn.e-corp-usa.com"]
ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1723, 3306, 3389, 5900, 8080, 8443, 10443]
sp = 61337
for i, port in enumerate(rnd.sample(ports, len(ports))):
    t = T(20, 52, 1.0) + i * 0.0011
    seq = rnd.getrandbits(32)
    emit(Ether(src=EA_MAC, dst=GW_MAC) / IP(src=EA, dst=target, ttl=rnd.choice((37, 41, 53)), id=rnd.getrandbits(16)) /
         TCP(sport=sp, dport=port, flags="S", seq=seq, window=1024, options=[("MSS", 1460)]), t)
    if port in (443, 1723, 8443):
        emit(Ether(src=GW_MAC, dst=EA_MAC) / IP(src=target, dst=EA, ttl=49) / TCP(sport=port, dport=sp, flags="SA", seq=rnd.getrandbits(32), ack=seq + 1, window=14600, options=[("MSS", 1380)]), t + 0.071)
        emit(Ether(src=EA_MAC, dst=GW_MAC) / IP(src=EA, dst=target, ttl=128) / TCP(sport=sp, dport=port, flags="R", seq=seq + 1, window=0), t + 0.0712)
    elif port in (22, 80):
        emit(Ether(src=GW_MAC, dst=EA_MAC) / IP(src=target, dst=EA, ttl=49) / TCP(sport=port, dport=sp, flags="RA", seq=0, ack=seq + 1, window=0), t + 0.070)
    # other ports filtered (no answer)

# ------------------------------------------------------------------ 21:05 SMTP submission (plaintext AUTH LOGIN)
dns("mail.cypherbox.net", T(21, 5, 50))
sm = TCPConn(EA, HOSTS["mail.cypherbox.net"], 587, T(21, 5, 50.1)).open(0.035)
b64 = lambda s: base64.b64encode(s.encode()).decode()
sm.recv("220 mail.cypherbox.net ESMTP Postfix (Debian/GNU)\r\n")
sm.send("EHLO [10.0.42.17]\r\n"); sm.recv("250-mail.cypherbox.net\r\n250-PIPELINING\r\n250-SIZE 20480000\r\n250-AUTH PLAIN LOGIN\r\n250-8BITMIME\r\n250 DSN\r\n")
sm.send("AUTH LOGIN\r\n"); sm.recv("334 VXNlcm5hbWU6\r\n")
sm.send(b64("e.alderson@cypherbox.net") + "\r\n"); sm.recv("334 UGFzc3dvcmQ6\r\n")
sm.send(b64("qwerty-the-fish-0509") + "\r\n"); sm.recv("235 2.7.0 Authentication successful\r\n")
sm.send("MAIL FROM:<e.alderson@cypherbox.net>\r\n"); sm.recv("250 2.1.0 Ok\r\n")
sm.send("RCPT TO:<d0lores.h4ze@cypherbox.net>\r\n"); sm.recv("250 2.1.5 Ok\r\n")
sm.send("DATA\r\n"); sm.recv("354 End data with <CR><LF>.<CR><LF>\r\n")
sm.send("Message-ID: <5a1e0509.2105@cypherbox.net>\r\nDate: Sat, 9 May 2015 21:06:31 -0400\r\nFrom: e.alderson@cypherbox.net\r\nTo: d0lores.h4ze@cypherbox.net\r\n"
        "Subject: backup\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.3; WOW64; rv:31.0) Gecko/20100101 Thunderbird/31.6.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        "the plan is in keys.7z on the arcade box. encrypted.\r\nyou know the wheel and the year. don't write it down.\r\n\r\n- E\r\n.\r\n")
sm.recv("250 2.0.0 Ok: queued as 3F2A1C0509\r\n"); sm.send("QUIT\r\n"); sm.recv("221 2.0.0 Bye\r\n"); sm.close()

# ------------------------------------------------------------------ 21:20 DNS tunnel (TXT) to wr-relay.net
msg_out = "SAMSEPI0L READY STAGE1 ARMED"
msg_in = "WR: KEYS STAY WITH US. COLBY STORY HOLDS. 2200 EDT. DO NOT CONTACT AGAIN."
b32 = lambda s: base64.b32encode(s.encode()).decode().rstrip("=").lower()
up = b32(msg_out)
down = base64.b64encode(msg_in.encode()).decode()
chunks_up = [up[i:i + 30] for i in range(0, len(up), 30)]
chunks_dn = [down[i:i + 40] for i in range(0, len(down), 40)]
n = max(len(chunks_up), len(chunks_dn))
for i in range(n):
    sub = chunks_up[i] if i < len(chunks_up) else "poll"
    dns(f"{i:02d}.{sub}.t.wr-relay.net", T(21, 20, 3 + i * 4.2), qtype="TXT", answer=(chunks_dn[i] if i < len(chunks_dn) else "ACK"))

# ------------------------------------------------------------------ 21:30 Dark Army ack (zip, ZipCrypto pw = ARG)
tmpd = tempfile.mkdtemp()
open(os.path.join(tmpd, "stage2_ack.txt"), "w", newline="\r\n").write(
    "STAGE TWO ACKNOWLEDGED\n\nTargets: E Corp primary data centers (NY-1, NY-2, Dallas)\nWindow: 2015-05-09 22:00 EDT, same hour as stage one\n"
    "Key material: retained by us. fsociety will never hold it.\nCondition: CS30 attribution remains on T. Colby.\n\n- WR\n\nFLAG: FSOC{d4rk_4rmy_h0ld5_th3_k3y5}\n")
t = (dt.datetime(2015, 5, 9, 21, 28) - EDT - dt.datetime(1970, 1, 1)).total_seconds()
os.utime(os.path.join(tmpd, "stage2_ack.txt"), (t, t))
zp = os.path.join(tmpd, "stage2_ack.zip")
subprocess.run([r"C:\Program Files\7-Zip\7z.exe", "a", "-tzip", "-mem=ZipCrypto", "-peldorado", zp, "stage2_ack.txt"], cwd=tmpd, check=True, capture_output=True)
zdata = open(zp, "rb").read()
dns("cdn.d4rkarmy.biz", T(21, 30, 40))
http(T(21, 30, 40.2), "cdn.d4rkarmy.biz", ["Accept: */*", "Accept-Language: en-US"], path="/s2/stage2_ack.zip",
     ua="Mozilla/5.0 (Windows NT 6.3; WOW64; rv:37.0) Gecko/20100101 Firefox/37.0",
     resp_hdrs=["Server: nginx", "Content-Type: application/zip", 'Content-Disposition: attachment; filename="stage2_ack.zip"',
                "Last-Modified: Sun, 10 May 2015 01:28:00 GMT"], resp_body=zdata)

# ------------------------------------------------------------------ 21:40-22:35 Raspberry Pi relay (HTTP API, Basic auth)
AUTH = "Authorization: Basic " + b64("samsepi0l:STLMTN-vault-b!")
UA = "python-requests/2.7.0 CPython/2.7.9 Windows/8.1"
dns("relay.smny1-hvac.net", T(21, 40, 0))
temps = {}
for k in range(12):
    hh, mm = divmod(21 * 60 + 40 + k * 5, 60)
    tt = T(hh, mm, 2 + rnd.uniform(0, 1))
    minutes_after = (hh * 60 + mm) - (22 * 60)
    if minutes_after < 0:
        st = {"node": "SMNY1-PI", "zone": "vault-b", "temp_c": round(18.0 + rnd.uniform(-0.2, 0.3), 1), "setpoint_c": 18.0, "mode": "monitor", "bms_alarm": "normal"}
    else:
        st = {"node": "SMNY1-PI", "zone": "vault-b", "temp_c": round(18.4 + minutes_after * 1.55 + rnd.uniform(0, 0.4), 1), "setpoint_c": "override",
              "mode": "override", "bms_alarm": "suppressed"}
    temps[f"{hh}:{mm:02d}"] = st["temp_c"]
    import json
    http(tt, "relay.smny1-hvac.net", [AUTH, "Accept: application/json"], path="/api/v1/status?node=SMNY1-PI", ua=UA,
         resp_hdrs=["Server: Werkzeug/0.10.4 Python/2.7.9", "Content-Type: application/json"], resp_body=json.dumps(st))
task = json.dumps({"node": "SMNY1-PI", "zone": "vault-b", "action": "override", "target": "max", "suppress_bms_alarm": True,
                   "at": "2015-05-09T22:00:00-04:00", "operator": "samsepi0l"})
http(T(21, 58, 40.5), "relay.smny1-hvac.net", [AUTH, "Content-Type: application/json", "Accept: application/json"], body=task, method="POST",
     path="/api/v1/task", ua=UA, resp_head="HTTP/1.1 202 ACCEPTED", resp_hdrs=["Server: Werkzeug/0.10.4 Python/2.7.9", "Content-Type: application/json"],
     resp_body=json.dumps({"task_id": "t-0509-2200", "status": "scheduled", "node": "SMNY1-PI", "at": "2015-05-09T22:00:00-04:00"}))
http(T(22, 36, 10), "relay.smny1-hvac.net", [AUTH, "Accept: application/json"], path="/api/v1/status?node=SMNY1-PI", ua=UA,
     resp_head="HTTP/1.1 504 GATEWAY TIMEOUT", resp_hdrs=["Server: Werkzeug/0.10.4 Python/2.7.9", "Content-Type: application/json"],
     resp_body=json.dumps({"node": "SMNY1-PI", "error": "node unreachable (last seen 22:33:51)"}))

# ------------------------------------------------------------------ normal background traffic (benign, all LAN hosts)
NORMAL = {"time.windows.com": "198.51.100.40", "fe2.update.microsoft.com": "198.51.100.41", "settings-win.data.microsoft.com": "198.51.100.42",
          "ocsp.digicert.com": "198.51.100.140", "aus5.mozilla.org": "198.51.100.141", "shavar.services.mozilla.com": "198.51.100.142",
          "en.wikipedia.org": "198.51.100.120", "news.ycombinator.com": "192.0.2.44", "github.com": "192.0.2.45", "duckduckgo.com": "192.0.2.42",
          "safebrowsing.google.com": "198.51.100.100", "www.youtube.com": "198.51.100.102", "r3---sn-p5qlsnsr.googlevideo.com": "198.51.100.103",
          "i.ytimg.com": "198.51.100.107", "connectivitycheck.gstatic.com": "198.51.100.104", "mtalk.google.com": "198.51.100.105",
          "android.clients.google.com": "198.51.100.106", "2.android.pool.ntp.org": "192.0.2.15",
          "www.reddit.com": "198.51.100.130", "www.redditstatic.com": "198.51.100.131", "www.nytimes.com": "192.0.2.30", "static01.nyt.com": "192.0.2.31",
          "time.apple.com": "192.0.2.10", "init.itunes.apple.com": "192.0.2.11", "p26-keyvalueservice.icloud.com": "192.0.2.12",
          "gw-ny2.cloakvpn.net": "192.0.2.55"}
HOSTS.update(NORMAL)
ISSUER = {"fe2.update.microsoft.com": "Microsoft IT SSL SHA2", "settings-win.data.microsoft.com": "Microsoft IT SSL SHA2",
          "aus5.mozilla.org": "DigiCert SHA2 Secure Server CA", "shavar.services.mozilla.com": "DigiCert SHA2 Secure Server CA",
          "en.wikipedia.org": "GlobalSign Organization Validation CA - SHA256 - G2", "news.ycombinator.com": "COMODO RSA Domain Validation Secure Server CA",
          "github.com": "DigiCert SHA2 Extended Validation Server CA", "duckduckgo.com": "DigiCert SHA2 Secure Server CA",
          "www.reddit.com": "DigiCert SHA2 High Assurance Server CA", "www.redditstatic.com": "DigiCert SHA2 High Assurance Server CA",
          "init.itunes.apple.com": "Apple Server Authentication CA", "p26-keyvalueservice.icloud.com": "Apple Server Authentication CA",
          "mail.cypherbox.net": "COMODO RSA Domain Validation Secure Server CA"}
CERTS = {}
FF = "Mozilla/5.0 (Windows NT 6.3; WOW64; rv:37.0) Gecko/20100101 Firefox/37.0"
CHROME = "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/42.0.2311.135 Safari/537.36"


def tls(cli, sni, t, exchanges, rtt=0.02, port=443, close=True, lookup=True):
    """Browser-style HTTPS session: DNS, handshake with a CA-issued cert, then (up, down, think-time) exchanges."""
    if lookup:
        dns(sni, t, cli=cli); t += 0.05
    if sni not in CERTS:
        CERTS[sni] = make_cert(sni, ISSUER.get(sni, "Google Internet Authority G2"))
    c = TCPConn(cli, HOSTS[sni], port, t, sttl=rnd.choice((52, 54, 55, 57, 58))).open(rtt)
    c.send(client_hello(sni)); c.recv(server_hello(CERTS[sni]), rtt)
    c.send(b"\x14\x03\x03\x00\x01\x01" + appdata(40)); c.recv(b"\x14\x03\x03\x00\x01\x01" + appdata(40), rtt)
    for up, down, gap in exchanges:
        c.send(appdata(up), gap=gap); c.recv(appdata(down), rtt)
    if close:
        c.close()
    return c


def page(n=4, big=(8000, 60000)):
    return [(rnd.randint(350, 900), rnd.randint(*big), rnd.uniform(0.05, 0.4)) for _ in range(n)]


def ocsp_good():
    """A genuine (signed) OCSP 'good' response, so Wireshark dissects it cleanly."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509 import ocsp
    from cryptography.x509.oid import NameOID
    ik = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    nb = dt.datetime(2014, 10, 22)
    ic = (x509.CertificateBuilder().subject_name(name("DigiCert SHA2 Secure Server CA")).issuer_name(name("DigiCert Global Root CA"))
          .public_key(ik.public_key()).serial_number(0x01FDA3EB6ECA75C888438B724BCFBC91).not_valid_before(nb).not_valid_after(nb + dt.timedelta(days=3650)).sign(ik, hashes.SHA256()))
    lk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    lc = (x509.CertificateBuilder().subject_name(name("duckduckgo.com")).issuer_name(ic.subject).public_key(lk.public_key())
          .serial_number(0x08F5093535A33BB82C0047BEE8193E73).not_valid_before(dt.datetime(2015, 3, 2)).not_valid_after(dt.datetime(2017, 3, 7)).sign(ik, hashes.SHA256()))
    tu = dt.datetime(2015, 5, 9, 18, 21, 4)
    r = (ocsp.OCSPResponseBuilder().add_response(cert=lc, issuer=ic, algorithm=hashes.SHA1(), cert_status=ocsp.OCSPCertStatus.GOOD,
                                                  this_update=tu, next_update=tu + dt.timedelta(days=7), revocation_time=None, revocation_reason=None)
         .responder_id(ocsp.OCSPResponderEncoding.HASH, ic).sign(ik, hashes.SHA256()))
    return r.public_bytes(serialization.Encoding.DER)


def ntp(cli, server, t):
    sp = 123 if cli != PH else rnd.randint(40000, 60000)
    now = t + 2208988800
    emit(l2(cli, GW) / IP(src=cli, dst=HOSTS[server], ttl=TTL_OF[cli]) / UDP(sport=sp, dport=123) / NTP(version=3, mode=3, sent=now), t)
    emit(l2(GW, cli) / IP(src=HOSTS[server], dst=cli, ttl=55) / UDP(sport=123, dport=sp) /
         NTP(version=3, mode=4, stratum=2, poll=10, precision=-23, ref=now - 731.2, orig=now, recv=now + 0.0181, sent=now + 0.0183), t + 0.037)


def arp_probe(who, t):
    emit(Ether(src=GW_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=GW_MAC, psrc=GW, pdst=who), t)
    emit(Ether(src=MAC_OF[who], dst=GW_MAC) / ARP(op=2, hwsrc=MAC_OF[who], psrc=who, hwdst=GW_MAC, pdst=GW), t + 0.004)


# --- Elliot's laptop: Windows / Thunderbird / Firefox background and light browsing
ntp(EA, "time.windows.com", T(20, 31, 12.3))
tls(EA, "settings-win.data.microsoft.com", T(20, 31, 41), [(1900, 620, 0.1)])
imap = tls(EA, "mail.cypherbox.net", T(20, 32, 6), [(140, 920, 0.05), (110, 5200, 0.2), (70, 240, 0.3)], port=993, close=False)  # Thunderbird IMAPS, IDLE
for hh, mm, ss, up, down in [(20, 41, 9, 54, 54), (20, 50, 11, 54, 54), (20, 59, 13, 54, 54), (21, 6, 36, 1210, 160), (21, 8, 15, 54, 54),
                             (21, 17, 16, 54, 54), (21, 26, 18, 54, 54), (21, 35, 20, 54, 54), (21, 44, 22, 54, 54), (21, 53, 24, 54, 54),
                             (22, 2, 26, 54, 54), (22, 11, 28, 54, 54), (22, 20, 30, 54, 54), (22, 29, 32, 54, 54)]:
    imap.t = T(hh, mm, ss); imap.send(appdata(up), gap=0); imap.recv(appdata(down), 0.035)
tls(EA, "aus5.mozilla.org", T(20, 32, 31), [(520, 1800, 0.05)])
tls(EA, "shavar.services.mozilla.com", T(20, 32, 33), [(780, 3400, 0.05)])
tls(EA, "duckduckgo.com", T(20, 36, 11), page(3, (4000, 30000)))
tls(EA, "news.ycombinator.com", T(20, 36, 40), page(2, (6000, 14000)) + [(420, rnd.randint(9000, 40000), rnd.uniform(20, 90)) for _ in range(5)])
dns("ocsp.digicert.com", T(20, 36, 52))
http(T(20, 36, 52.1), "ocsp.digicert.com", ["Accept: */*", "Accept-Language: en-US,en;q=0.5", "Connection: keep-alive"], ua=FF,
     path="/MFEwTzBNMEswSTAJBgUrDgMCGgUABBQdI2%2BOBkuXH93foRUj4a7lAr4rGwQUUWj%2FkK8CB3U8zNllZGKiErhZcjsCEAj1CTU6M7gsAEe%2B6Bk%2Bc2k%3D",
     resp_hdrs=["Content-Type: application/ocsp-response", "Cache-Control: max-age=172800, public", "Server: ECS (nyb/1D13)"], resp_body=ocsp_good())
tls(EA, "fe2.update.microsoft.com", T(20, 45, 3), [(4200, 31000, 0.1), (2600, 8800, 0.4)])
tls(EA, "en.wikipedia.org", T(20, 48, 31), page(2) + [(480, rnd.randint(20000, 70000), rnd.uniform(30, 120)) for _ in range(4)])
tls(EA, "github.com", T(21, 12, 4), page(3, (12000, 50000)))
tls(EA, "settings-win.data.microsoft.com", T(21, 35, 44), [(2100, 640, 0.1)])
tls(EA, "shavar.services.mozilla.com", T(22, 2, 33), [(760, 2900, 0.05)])
tls(EA, "fe2.update.microsoft.com", T(22, 21, 7), [(3900, 12000, 0.1)])          # unattended, after the team left

# --- Mobley's desktop (Chrome on Windows 7): news, Reddit, YouTube
tls(MO, "safebrowsing.google.com", T(20, 33, 20), [(600, 2400, 0.05)])
nyt_html = ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>The New York Times - Breaking News, World News &amp; Multimedia</title>"
            "<link rel=\"stylesheet\" href=\"http://static01.nyt.com/css/0.1/screen/build/homepage/styles.css\"></head><body><div id=\"shell\">"
            + "<article class=\"story\"><h2 class=\"story-heading\"><a href=\"http://www.nytimes.com/2015/05/09/business/\">Markets</a></h2>"
            "<p class=\"summary\">Stocks ended the week higher as investors weighed jobs data.</p></article>" * 140 + "</div></body></html>\n")
dns("www.nytimes.com", T(20, 34, 2), cli=MO)
http(T(20, 34, 2.1), "www.nytimes.com", ["Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8", "Accept-Language: en-US,en;q=0.8"],
     ua=CHROME, cli=MO, resp_hdrs=["Server: Apache", "Content-Type: text/html; charset=utf-8", "Vary: Accept-Encoding", "X-Varnish: 1931203394"], resp_body=nyt_html)
dns("static01.nyt.com", T(20, 34, 2.6), cli=MO)
for i, (path, ctype, size) in enumerate([("/css/0.1/screen/build/homepage/styles.css", "text/css", 41000), ("/js2/build/homepage/top.js", "application/javascript", 62000),
                                         ("/images/2015/05/10/business/10MARKETS/10MARKETS-thumbStandard.jpg", "image/jpeg", 7400),
                                         ("/images/2015/05/10/nyregion/10SUBWAY/10SUBWAY-largeHorizontal375.jpg", "image/jpeg", 38000),
                                         ("/images/2015/05/10/technology/10HACK/10HACK-thumbStandard.jpg", "image/jpeg", 6900)]):
    http(T(20, 34, 2.7 + i * 0.21), "static01.nyt.com", ["Accept: */*", "Referer: http://www.nytimes.com/"], path=path, ua=CHROME, cli=MO,
         resp_hdrs=["Server: Apache", f"Content-Type: {ctype}", "Cache-Control: max-age=31536000"], resp_body=rnd.randbytes(size))
tls(MO, "www.reddit.com", T(20, 41, 15), page(3) + [(500, rnd.randint(15000, 45000), rnd.uniform(15, 70)) for _ in range(6)])
tls(MO, "www.redditstatic.com", T(20, 41, 16), page(4, (5000, 30000)))
tls(MO, "www.youtube.com", T(20, 52, 40), page(3, (30000, 90000)))
tls(MO, "i.ytimg.com", T(20, 52, 41), page(6, (4000, 12000)))
tls(MO, "r3---sn-p5qlsnsr.googlevideo.com", T(20, 52, 44), [(780, 98000 + rnd.randint(-9000, 9000), 0.1 if k == 0 else rnd.uniform(38, 55)) for k in range(34)])
tls(MO, "www.reddit.com", T(21, 31, 5), page(2) + [(500, rnd.randint(15000, 45000), rnd.uniform(15, 70)) for _ in range(4)])
tls(MO, "www.youtube.com", T(21, 46, 30), page(2, (30000, 90000)))
tls(MO, "r3---sn-p5qlsnsr.googlevideo.com", T(21, 46, 33), [(780, 98000 + rnd.randint(-9000, 9000), 0.1 if k == 0 else rnd.uniform(38, 55)) for k in range(12)])
tls(MO, "safebrowsing.google.com", T(22, 3, 20), [(600, 1900, 0.05)])

# --- Darlene's MacBook: Apple background, then everything through a VPN (her IRC session is not visible in clear)
ntp(DA, "time.apple.com", T(20, 33, 31))
tls(DA, "init.itunes.apple.com", T(20, 34, 10), [(460, 2300, 0.05)])
tls(DA, "p26-keyvalueservice.icloud.com", T(20, 34, 12), [(820, 1400, 0.05)])
dns("gw-ny2.cloakvpn.net", T(20, 38, 50), cli=DA)
VPN = HOSTS["gw-ny2.cloakvpn.net"]
vsp = 51194
sid_c, sid_s = rnd.randbytes(8), rnd.randbytes(8)


def ovpn(frm_cli, payload, t):
    if frm_cli:
        emit(l2(DA, VPN) / IP(src=DA, dst=VPN, ttl=64, id=rnd.getrandbits(16)) / UDP(sport=vsp, dport=1194) / Raw(payload), t)
    else:
        emit(l2(VPN, DA) / IP(src=VPN, dst=DA, ttl=49, id=rnd.getrandbits(16)) / UDP(sport=1194, dport=vsp) / Raw(payload), t)


def ctl(op, sid, acks, peer, pid, body=b""):
    a = bytes([len(acks)]) + b"".join(struct.pack(">I", x) for x in acks) + (peer if acks else b"")
    return bytes([op << 3]) + sid + a + (struct.pack(">I", pid) if pid is not None else b"") + body


tv = T(20, 38, 51)
ovpn(True, ctl(7, sid_c, [], None, 0), tv)                                    # P_CONTROL_HARD_RESET_CLIENT_V2
ovpn(False, ctl(8, sid_s, [0], sid_c, 0), tv + 0.08)                         # P_CONTROL_HARD_RESET_SERVER_V2
ovpn(True, ctl(5, sid_c, [0], sid_s, None), tv + 0.081)                      # P_ACK_V1
ovpn(True, ctl(4, sid_c, [], None, 1, client_hello("gw-ny2.cloakvpn.net")), tv + 0.082)
vcert = make_cert("gw-ny2.cloakvpn.net", "CloakVPN CA")
ovpn(False, ctl(4, sid_s, [1], sid_c, 1, server_hello(vcert)), tv + 0.165)
ovpn(True, ctl(4, sid_c, [1], sid_s, 2, b"\x14\x03\x03\x00\x01\x01" + appdata(40)), tv + 0.17)
ovpn(False, ctl(4, sid_s, [2], sid_c, 2, b"\x14\x03\x03\x00\x01\x01" + appdata(40)), tv + 0.25)
ovpn(True, ctl(4, sid_c, [2], sid_s, 3, appdata(310)), tv + 0.26)
ovpn(False, ctl(4, sid_s, [3], sid_c, 3, appdata(260)), tv + 0.34)
ovpn(True, ctl(5, sid_c, [3], sid_s, None), tv + 0.341)
tv += 0.5
pid = 1
while tv < T(22, 12, 30):
    r = rnd.random()
    if r < 0.6:                                   # keepalive ping / small chat traffic
        burst = [(True, rnd.choice((41, 41, 89, 105)))] + [(False, rnd.choice((41, 89, 121)))]
    elif r < 0.95:                                # IRC / messaging
        burst = [(rnd.random() < 0.5, rnd.randint(90, 260)) for _ in range(rnd.randint(2, 6))]
    else:                                         # a web page
        burst = [(True, rnd.randint(300, 700))] + [(False, 1400) for _ in range(rnd.randint(8, 30))] + [(True, 89)]
    for frm_cli, n in burst:
        ovpn(frm_cli, b"\x30" + struct.pack(">I", pid) + rnd.randbytes(n), tv)
        pid += 1; tv += rnd.uniform(0.001, 0.05)
    tv += rnd.uniform(4, 14)

# --- Elliot's phone (Nexus 5) joins the Wi-Fi at 20:36 and leaves with him at 22:12
pxid = 0x6E5A1E05
pchaddr = bytes.fromhex(PH_MAC.replace(":", "")) + bytes(10)
popts = [("vendor_class_id", b"dhcpcd-5.5.6"), ("hostname", b"android-3f0b5a1e0509c0de")]
emit(Ether(src=PH_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255", ttl=64) / UDP(sport=68, dport=67) /
     BOOTP(op=1, xid=pxid, chaddr=pchaddr) / DHCP(options=[("message-type", "discover"), ("client_id", b"\x01" + pchaddr[:6]), ("max_dhcp_size", 1500)] + popts +
                                                   [("param_req_list", [1, 33, 3, 6, 15, 28, 51, 58, 59]), "end"]), T(20, 36, 17.402))
emit(Ether(src=GW_MAC, dst=PH_MAC) / IP(src=GW, dst=PH) / UDP(sport=67, dport=68) / BOOTP(op=2, xid=pxid, yiaddr=PH, chaddr=pchaddr) /
     DHCP(options=[("message-type", "offer")] + srv_opts), T(20, 36, 17.415))
emit(Ether(src=PH_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255", ttl=64) / UDP(sport=68, dport=67) /
     BOOTP(op=1, xid=pxid, chaddr=pchaddr) / DHCP(options=[("message-type", "request"), ("client_id", b"\x01" + pchaddr[:6]), ("requested_addr", PH),
                                                   ("server_id", GW), ("max_dhcp_size", 1500)] + popts + [("param_req_list", [1, 33, 3, 6, 15, 28, 51, 58, 59]), "end"]), T(20, 36, 17.6))
emit(Ether(src=GW_MAC, dst=PH_MAC) / IP(src=GW, dst=PH) / UDP(sport=67, dport=68) / BOOTP(op=2, xid=pxid, yiaddr=PH, chaddr=pchaddr) /
     DHCP(options=[("message-type", "ack")] + srv_opts), T(20, 36, 17.611))
dns("connectivitycheck.gstatic.com", T(20, 36, 18.2), cli=PH)
http(T(20, 36, 18.25), "connectivitycheck.gstatic.com", ["Connection: Keep-Alive", "Accept-Encoding: gzip"], path="/generate_204", cli=PH,
     ua="Dalvik/2.1.0 (Linux; U; Android 5.1; Nexus 5 Build/LMY47I)", resp_head="HTTP/1.1 204 No Content")
dns("2.android.pool.ntp.org", T(20, 36, 18.9), cli=PH)
ntp(PH, "2.android.pool.ntp.org", T(20, 36, 19.0))
gcm = tls(PH, "mtalk.google.com", T(20, 36, 19.4), [(310, 420, 0.05)], port=5228, close=False)     # GCM push channel
for k in range(1, 7):
    gcm.t = T(20, 36, 19.4) + k * 900 + rnd.uniform(0, 20); gcm.send(appdata(rnd.choice((31, 31, 180))), gap=0); gcm.recv(appdata(31), 0.03)
tls(PH, "android.clients.google.com", T(20, 37, 2), [(900, 6400, 0.1), (700, 3300, 0.6)])
tls(PH, "android.clients.google.com", T(21, 21, 40), [(860, 2100, 0.1)])

# MOBLEY-PC renews its lease (T1 = 6 h after it joined at ~15:01)
mxid, mch = 0x31a7c0de, bytes.fromhex(MO_MAC.replace(":", "")) + bytes(10)
emit(l2(MO, GW) / IP(src=MO, dst=GW, ttl=128) / UDP(sport=68, dport=67) / BOOTP(op=1, xid=mxid, ciaddr=MO, chaddr=mch) /
     DHCP(options=[("message-type", "request"), ("client_id", b"\x01" + mch[:6]), ("hostname", b"MOBLEY-PC"), ("client_FQDN", b"\x00\x00\x00MOBLEY-PC"),
                   ("vendor_class_id", b"MSFT 5.0"), ("param_req_list", [1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43]), "end"]), T(21, 1, 14.31))
emit(l2(GW, MO) / IP(src=GW, dst=MO) / UDP(sport=67, dport=68) / BOOTP(op=2, xid=mxid, ciaddr=MO, yiaddr=MO, chaddr=mch) /
     DHCP(options=[("message-type", "ack")] + srv_opts), T(21, 1, 14.322))
for k in range(25):                                                          # Mobley's Windows asks for WPAD too
    emit(Ether(src=MO_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src=MO, dst="10.0.42.255", ttl=128) / UDP(sport=137, dport=137) / nbns_wpad(), T(20, 31, 30) + k * 250 + rnd.uniform(0, 40))

for t0 in (T(20, 50, 7), T(21, 20, 7), T(21, 50, 7)):                       # router refreshing its ARP cache
    for i, who in enumerate((EA, DA, MO, PH)):
        arp_probe(who, t0 + i * 0.6)
arp_probe(EA, T(22, 20, 7))

pkts.sort(key=lambda p: p.time)
wrpcap(OUT, pkts)
print("packets:", len(pkts), "->", OUT)
print("temps:", temps)
