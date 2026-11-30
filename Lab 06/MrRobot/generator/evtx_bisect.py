"""Find which generated events make wevtapi reject the EVTX: write each record alone and in chunk-sized groups, test with Get-WinEvent."""
import os, subprocess, sys, tempfile
import evtx_writer as W

sys.argv = [sys.argv[0], tempfile.mkdtemp()]
src = open(os.path.join(os.path.dirname(__file__), "gen_logs.py"), encoding="utf-8-sig").read()
captured = {}
orig = W.write
W.write = lambda path, events: captured.__setitem__(os.path.basename(path), events)
exec(compile(src, "gen_logs.py", "exec"), {"__name__": "x"})
W.write = orig


def ok(events):
    p = os.path.join(tempfile.mkdtemp(), "t.evtx")
    orig(p, events)
    r = subprocess.run(["powershell", "-NoProfile", "-Command", f"try {{ (Get-WinEvent -Path '{p}' -Oldest -ErrorAction Stop).Count }} catch {{ 'ERR' }}"],
                       capture_output=True, text=True, timeout=60)
    return "ERR" not in r.stdout, r.stdout.strip()


for name, evs in captured.items():
    evs = sorted(evs, key=lambda e: e[0])
    print(name, len(evs), "all:", ok(evs))
    seen = set()
    for i, e in enumerate(evs):
        root = e[1](1)
        eid = root[2][0][2][1][3]
        if eid in seen:
            continue
        seen.add(eid)
        print("  single EventID", eid, ok([e]))

