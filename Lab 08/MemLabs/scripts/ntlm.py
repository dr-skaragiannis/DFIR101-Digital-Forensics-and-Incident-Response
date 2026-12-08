"""Υπολογίζει το NTLM hash (MD4 πάνω σε UTF-16LE) ενός κωδικού, για επαλήθευση.
Χρήση: python ntlm.py "κωδικός"
"""
import sys
from Crypto.Hash import MD4  # pip install pycryptodome

pw = sys.argv[1]
print(f"{pw}  ->  NTLM {MD4.new(pw.encode('utf-16le')).hexdigest()}")
