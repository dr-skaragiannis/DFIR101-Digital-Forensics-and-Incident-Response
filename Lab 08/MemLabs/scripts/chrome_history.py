"""Εκτυπώνει τα URL από βάση Chrome History (SQLite) με χρονολογική σειρά.
Χρήση: python chrome_history.py History.sqlite [φίλτρο]
"""
import datetime
import sqlite3
import sys

db, flt = sys.argv[1], (sys.argv[2].lower() if len(sys.argv) > 2 else "")
con = sqlite3.connect(db)
for url, title, ts in con.execute("SELECT url, title, last_visit_time FROM urls ORDER BY last_visit_time"):
    if flt and flt not in url.lower() and flt not in (title or "").lower():
        continue
    # Ο Chrome μετρά μικροδευτερόλεπτα από 1/1/1601 (WebKit time)
    when = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ts)
    print(f"{when:%Y-%m-%d %H:%M:%S}  {url}  [{title}]")
