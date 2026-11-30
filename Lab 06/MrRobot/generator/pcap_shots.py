"""Run the tshark/CLI steps of the PCAP exercise and render their real output as console screenshots."""
import base64, json, os, subprocess, sys, tempfile
from PIL import Image, ImageDraw, ImageFont

PCAP, OUT = sys.argv[1], sys.argv[2]
WS = r"C:\Program Files\Wireshark"
TS, CAP = os.path.join(WS, "tshark.exe"), os.path.join(WS, "capinfos.exe")


def run(args):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.rstrip().splitlines()


def render(name, title, lines):
    fnt = ImageFont.truetype("consola.ttf", 16)
    w = min(1900, max(80, max(len(l) for l in lines) + 2) * 9 + 20)
    im = Image.new("RGB", (w, 40 + 21 * (len(lines) + 1)), (12, 12, 12))
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, w, 28), fill=(40, 40, 40))
    d.text((10, 5), title, font=fnt, fill=(220, 220, 220))
    for i, l in enumerate(lines):
        d.text((10, 38 + i * 21), l, font=fnt, fill=(90, 220, 120) if l.startswith(("PS>", "$ ")) else (215, 215, 215))
    im.save(os.path.join(OUT, name))
    print("saved", name)


f = PCAP
render("P12_capinfos_overview.png", "capinfos / tshark - capture overview",
       ["$ capinfos -aecu EV02_FSOC-ARCADE_uplink_20150509.pcap"] + run([CAP, "-M", "-a", "-e", "-c", "-u", f])[1:] + ["",
        "$ tshark -r EV02... -q -z endpoints,ip"] + run([TS, "-r", f, "-q", "-z", "endpoints,ip"])[4:-1])

conv = run([TS, "-r", f, "-q", "-z", "conv,tcp"])
render("P13_tshark_tcp_conversations.png", "tshark - TCP conversations (top)", ["$ tshark -r EV02... -q -z conv,tcp"] + conv[1:22])

tmp = tempfile.mkdtemp()
run([TS, "-r", f, "-q", "--export-objects", f"http,{tmp}"])
objs = [f"{n:<28} {os.path.getsize(os.path.join(tmp, n)):>6} bytes" for n in sorted(os.listdir(tmp))]
z = os.path.join(tmp, "stage2_ack.zip")
lst = run([r"C:\Program Files\7-Zip\7z.exe", "l", "-slt", z])
bad = subprocess.run([r"C:\Program Files\7-Zip\7z.exe", "t", "-pfsociety", z], capture_output=True, text=True)
good = run([r"C:\Program Files\7-Zip\7z.exe", "e", "-so", "-peldorado", z])
render("P14_export_objects_zip_decrypt.png", "File > Export Objects > HTTP  +  7-Zip (password from the IRC topic / ARG)",
       ["$ tshark -r EV02... --export-objects http,./objs   (HTTP responses with content)"] + objs + ["",
        "$ 7z l -slt stage2_ack.zip"] + [l for l in lst if l.startswith(("Path", "Size", "Modified", "Encrypted", "Method"))][-5:] + [
        "$ 7z t -pfsociety stage2_ack.zip"] + [l for l in (bad.stdout + bad.stderr).splitlines() if "Wrong" in l or "ERROR" in l][:1] + [
        "$ 7z e -so -peldorado stage2_ack.zip"] + good)

txt = run([TS, "-r", f, "-Y", "dns.qry.type==16 && dns.flags.response==1", "-T", "fields", "-e", "frame.time_epoch", "-e", "dns.qry.name", "-e", "dns.txt"])
names = [t.split("\t")[1] for t in txt]
up = "".join(n.split(".")[1] for n in names if n.split(".")[1] != "poll")
up_dec = base64.b32decode(up.upper() + "=" * (-len(up) % 8)).decode()
down = "".join(t.split("\t")[2] for t in txt)
render("P15_dns_tunnel_decode.png", "tshark + Python - DNS TXT tunnel (t.wr-relay.net)",
       ["$ tshark -r EV02... -Y \"dns.qry.type==16 && dns.flags.response==1\" -T fields -e dns.qry.name -e dns.txt"] +
       [t.split("\t", 1)[1].replace("\t", "   TXT=") for t in txt] + ["",
        ">>> base64.b32decode(''.join(label[1] of each query).upper() + padding)   # client -> server", "    " + up_dec,
        ">>> base64.b64decode(''.join(TXT answers))                                # server -> client", "    " + base64.b64decode(down).decode()])

rows = run([TS, "-r", f, "-Y", "http.response && tcp.srcport==8080", "-T", "fields", "-e", "frame.time_epoch", "-e", "http.response.code", "-e", "http.file_data"])
lines = ["$ tshark -r EV02... -Y \"http.response && tcp.srcport==8080\" -T fields -e frame.time_epoch -e http.response.code -e http.file_data", ""]
for r in rows:
    tm, code, body = (r.split("\t") + ["", ""])[:3]
    body = bytes.fromhex(body).decode() if all(c in "0123456789abcdef" for c in body) and body else body
    try:
        j = json.loads(body)
        body = f"temp_c={j.get('temp_c', '-')}  mode={j.get('mode', j.get('status', '-'))}  bms_alarm={j.get('bms_alarm', '-')}" + (f"  error={j['error']}" if "error" in j else "") + (f"  task={j['task_id']}" if "task_id" in j else "")
    except Exception:
        pass
    import datetime as dt; u = dt.datetime.utcfromtimestamp(float(tm)); lines.append(f"{u:%Y-%m-%d %H:%M:%S} UTC ({u - dt.timedelta(hours=4):%H:%M:%S} EDT)  {code}  {body}")
render("P16_pi_status_timeline.png", "tshark - Raspberry Pi relay (SMNY1-PI) responses", lines)


# host profiling: separate the normal LAN devices from the suspect laptop
prof = {}
for r in run([TS, "-r", f, "-Y", "ip.src >= 10.0.42.2 && ip.src <= 10.0.42.254", "-T", "fields", "-e", "ip.src", "-e", "eth.src_resolved", "-e", "ip.ttl",
              "-e", "dhcp.option.hostname", "-e", "dns.resp.name", "-e", "dns.resp.name", "-e", "http.user_agent", "-e", "udp.dstport", "-e", "tcp.dstport"]):
    ip, mac, ttl, hn, _, mname, ua, up, tp = (r.split("\t") + [""] * 9)[:9]
    p = prof.setdefault(ip, {"mac": mac, "ttl": set(), "name": set(), "ua": set(), "pk": 0})
    p["pk"] += 1; p["ttl"].add(ttl)
    if hn: p["name"].add(hn)
    if mname and "local" in mname: p["name"].add(mname)
    if ua: p["ua"].add(ua[:95])
for r in run([TS, "-r", f, "-Y", "dhcp.option.dhcp == 3", "-T", "fields", "-e", "eth.src_resolved", "-e", "dhcp.option.hostname", "-e", "dhcp.option.requested_ip_address"]):
    mac, hn, req = (r.split("	") + ["", ""])[:3]
    if req in prof:                                  # DHCP Request comes from 0.0.0.0: tie it to the IP it asks for
        prof[req]["name"].add(hn + " (DHCP)")
lines = ["$ tshark -r EV02... -Y \"ip.src in 10.0.42.0/24\" -T fields -e ip.src -e eth.src_resolved -e ip.ttl -e dhcp.option.hostname -e mdns... -e http.user_agent", "",
         f"{'IP':<12} {'MAC (vendor)':<26} {'TTL':<6} {'pkts':>6}  hostname / User-Agent"]
for ip in sorted(prof, key=lambda x: int(x.split(".")[-1])):
    p = prof[ip]
    lines.append(f"{ip:<12} {p['mac']:<26} {','.join(sorted(p['ttl'])):<6} {p['pk']:>6}  {', '.join(sorted(p['name'])) or '-'}")
    for u in sorted(p["ua"]):
        lines.append(f"{'':<54}UA: {u}")
render("P17_lan_host_profiles.png", "tshark - LAN host profiling (who is who on funsociety.lan)", lines)

# TLS servers: SNI + certificate issuer per stream (normal CA-signed vs Tor-style random names)
sni = {}
for r in run([TS, "-r", f, "-Y", "tls.handshake.type == 1", "-T", "fields", "-e", "tcp.stream", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tls.handshake.extensions_server_name"]):
    s_, src, dst, port, name = (r.split("\t") + [""] * 5)[:5]
    if s_:                                   # skip the TLS carried inside OpenVPN (UDP)
        sni[s_] = (src, f"{dst}:{port}", name)
iss = {}
for r in run([TS, "-r", f, "-Y", "tls.handshake.type == 11", "-T", "fields", "-e", "tcp.stream", "-e", "x509sat.printableString", "-e", "x509sat.uTF8String"]):
    s_, a, b = (r.split("\t") + ["", ""])[:3]
    iss[s_] = (a or b).split(",")[0]
seen, lines = set(), ["$ tshark -r EV02... -Y \"tls.handshake.type==1 || tls.handshake.type==11\" -T fields -e tcp.stream -e tls.handshake.extensions_server_name -e x509sat...", "",
                      f"{'client':<12} {'server:port':<22} {'SNI':<34} certificate issuer"]
for s_ in sorted(sni, key=int):
    src, dst, name = sni[s_]
    if (src, dst) in seen:
        continue
    seen.add((src, dst))
    lines.append(f"{src:<12} {dst:<22} {name:<34} {iss.get(s_, '-')}")
render("P18_tls_sni_vs_issuer.png", "tshark - HTTPS servers: SNI vs certificate issuer (normal vs Tor)", lines)
