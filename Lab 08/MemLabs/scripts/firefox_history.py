"""Εκτυπώνει τις επισκέψεις από το places.sqlite του Firefox (μαζί με το -wal αν υπάρχει δίπλα).
Χρήση: python firefox_history.py places.sqlite [φίλτρο]
Αν υπάρχει αρχείο places.sqlite-wal στον ίδιο φάκελο, το SQLite το εφαρμόζει αυτόματα.
"""
import datetime
import sqlite3
import sys

db, flt = sys.argv[1], (sys.argv[2].lower() if len(sys.argv) > 2 else "")
con = sqlite3.connect(db)
q = """SELECT v.visit_date, p.url, p.title FROM moz_historyvisits v
       JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date"""
seen = set()
for ts, url, title in con.execute(q):
    if flt and flt not in url.lower() and flt not in (title or "").lower():
        continue
    if (url, title) in seen:
        continue
    seen.add((url, title))
    when = datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=ts)  # PRTime: μs από 1970
    print(f"{when:%Y-%m-%d %H:%M:%S}  {url[:95]}  [{title or ''}]")
