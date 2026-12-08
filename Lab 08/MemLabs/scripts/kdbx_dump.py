"""Ανοίγει βάση KeePass (.kdbx) που εξήχθη από μνήμη και τυπώνει τις εγγραφές.
Το dumpfiles γεμίζει το αρχείο με μηδενικά ως το τέλος της σελίδας (4096 bytes),
οπότε δοκιμάζουμε μήκη μετά την αφαίρεση των τελικών μηδενικών.
Χρήση: python kdbx_dump.py Hidden.kdbx P4SSw0rd_123      (pip install pykeepass)
"""
import os
import sys
import tempfile

from pykeepass import PyKeePass

path, password = sys.argv[1], sys.argv[2]
data = open(path, "rb").read()
end = len(data.rstrip(b"\0"))
tmp = os.path.join(tempfile.gettempdir(), "trimmed.kdbx")
for size in range(end, end + 16):
    open(tmp, "wb").write(data[:size])
    try:
        kp = PyKeePass(tmp, password=password)
        break
    except Exception:
        continue
else:
    sys.exit("Αποτυχία: λάθος κωδικός ή κατεστραμμένο αρχείο")

print(f"[+] {path}: {len(data)} bytes, πραγματικό μέγεθος {size} bytes")
for e in kp.entries:
    print(f"{e.group.name:12} | {e.title:15} | {e.username:10} | {e.password}")
