"""Join the two parts of the evidence archive, verify SHA-256 and decompress ecorp-ledger01.lime."""
import hashlib
import lzma
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PARTS = ["ecorp-ledger01.lime.xz.001", "ecorp-ledger01.lime.xz.002"]
OUT = os.path.join(HERE, "ecorp-ledger01.lime")


def expected():
    sums = {}
    for line in open(os.path.join(HERE, "SHA256SUMS.txt"), encoding="ascii"):
        digest, name = line.split()
        sums[name] = digest
    return sums


def main():
    sums = expected()
    dec, h = lzma.LZMADecompressor(), hashlib.sha256()
    with open(OUT, "wb") as out:
        for part in PARTS:
            ph = hashlib.sha256()
            with open(os.path.join(HERE, part), "rb") as f:
                while chunk := f.read(1 << 22):
                    ph.update(chunk)
                    data = dec.decompress(chunk)
                    h.update(data)
                    out.write(data)
            ok = ph.hexdigest() == sums[part]
            print(f"{part}: {'OK' if ok else 'SHA-256 MISMATCH'}")
    ok = h.hexdigest() == sums["ecorp-ledger01.lime"]
    print(f"ecorp-ledger01.lime: {os.path.getsize(OUT)} bytes, SHA-256 {h.hexdigest()}")
    print("Integrity verified." if ok else "WARNING: hash does not match SHA256SUMS.txt")


if __name__ == "__main__":
    main()
