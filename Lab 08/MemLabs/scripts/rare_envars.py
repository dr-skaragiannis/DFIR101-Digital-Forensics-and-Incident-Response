"""Βρίσκει "σπάνιες" μεταβλητές περιβάλλοντος στην έξοδο του envars (least frequency of occurrence).
Οι μεταβλητές που ορίζουν τα ίδια τα Windows είναι γνωστές, ό,τι δεν είναι στη λίστα ξεχωρίζει.
Χρήση: volatility.exe ... envars > envars.txt ; python rare_envars.py envars.txt
"""
import collections
import re
import sys

STANDARD = {
    "ALLUSERSPROFILE", "APPDATA", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432",
    "COMPUTERNAME", "COMSPEC", "FP_NO_HOST_CHECK", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "LOGONSERVER",
    "NUMBER_OF_PROCESSORS", "OS", "PATH", "PATHEXT", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
    "PSMODULEPATH", "PUBLIC", "SESSIONNAME", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "TMP", "USERDOMAIN",
    "USERNAME", "USERPROFILE", "WINDIR", "WINDOWS_TRACING_FLAGS", "WINDOWS_TRACING_LOGFILE", "PROCESSOR_ARCHITEW6432",
    "PROMPT", "=::", "=C:", "OANOCACHE", "CHROME_RESTART",
}

counts, example = collections.Counter(), {}
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = re.match(r"\s*(\d+)\s+(\S.{0,19}?)\s+0x[0-9a-f]+\s+(.+?)\s{2,}(.*)$", line)
    if not m:
        continue
    pid, proc, var, val = m.groups()
    if var.upper() in STANDARD or var.upper().startswith(("MPCONFIG_", "MOZ_", "VBOX")):
        continue
    counts[var] += 1
    example.setdefault(var, f"{proc.strip()} ({pid}): {val.strip()}")

for var, n in counts.most_common():
    print(f"{n:3d} x  {var:<22} π.χ. {example[var]}")
