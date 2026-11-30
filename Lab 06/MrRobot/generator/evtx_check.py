"""Parse an EVTX with python-evtx in a worker process with a timeout (guards against parser loops)."""
import multiprocessing as mp, sys


def _parse(path, q):
    import Evtx.Evtx as E
    out = []
    with E.Evtx(path) as f:
        for i, r in enumerate(f.records()):
            out.append(r.xml())
            if i > 2000:
                break
    q.put(out)


if __name__ == "__main__":
    q = mp.Queue()
    p = mp.Process(target=_parse, args=(sys.argv[1], q))
    p.start()
    p.join(int(sys.argv[2]) if len(sys.argv) > 2 else 20)
    if p.is_alive():
        p.terminate()
        print("TIMEOUT")
        sys.exit(1)
    recs = q.get()
    print("records:", len(recs))
    for x in recs[: int(sys.argv[3]) if len(sys.argv) > 3 else 1]:
        print(x[:1500])
