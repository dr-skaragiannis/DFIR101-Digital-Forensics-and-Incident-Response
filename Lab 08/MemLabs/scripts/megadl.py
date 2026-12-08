"""Minimal MEGA public-file downloader (legacy #!id!key links).
Usage: python megadl.py <link> <out_dir>
"""
import base64, json, os, struct, sys, urllib.request
from Crypto.Cipher import AES
from Crypto.Util import Counter


def b64d(s):
    s = s.replace('-', '+').replace('_', '/').replace(',', '')
    return base64.b64decode(s + '=' * (-len(s) % 4))


def api(payload, q=''):
    req = urllib.request.Request('https://g.api.mega.co.nz/cs?id=1' + q, data=json.dumps([payload]).encode(),
                                 headers={'Content-Type': 'application/json'})
    return json.loads(urllib.request.urlopen(req).read())[0]


def folder(link, out_dir):
    """Download every file of a legacy #F!id!key folder link."""
    fid, key = link.split('#F!', 1)[1].split('!')[:2]
    fkey = b64d(key)
    nodes = api({'a': 'f', 'c': 1, 'r': 1}, '&n=' + fid)['f']
    for n in nodes:
        if n['t'] != 0:
            continue
        enc = b64d(n['k'].split(':', 1)[1])
        k = AES.new(fkey, AES.MODE_ECB).decrypt(enc)
        a = struct.unpack('>8I', k)
        aes_key = struct.pack('>4I', a[0] ^ a[4], a[1] ^ a[5], a[2] ^ a[6], a[3] ^ a[7])
        iv = struct.pack('>2I', a[4], a[5]) + b'\0' * 8
        attr = AES.new(aes_key, AES.MODE_CBC, b'\0' * 16).decrypt(b64d(n['a']))
        name = json.loads(attr.rstrip(b'\0').decode()[4:])['n']
        url = api({'a': 'g', 'g': 1, 'n': n['h']}, '&n=' + fid)['g']
        dec = AES.new(aes_key, AES.MODE_CTR, counter=Counter.new(128, initial_value=int.from_bytes(iv, 'big')))
        with urllib.request.urlopen(url) as r, open(os.path.join(out_dir, name), 'wb') as f:
            f.write(dec.decrypt(r.read()))
        print('done', name, n['s'])


def main(link, out_dir):
    if '#F!' in link:
        return folder(link, out_dir)
    frag = link.split('#!', 1)[1] if '#!' in link else link.split('/file/', 1)[1].replace('#', '!')
    fid, key = frag.split('!')[:2]
    k = b64d(key)
    a = struct.unpack('>8I', k)
    aes_key = struct.pack('>4I', a[0] ^ a[4], a[1] ^ a[5], a[2] ^ a[6], a[3] ^ a[7])
    iv = struct.pack('>2I', a[4], a[5]) + b'\0' * 8

    req = urllib.request.Request('https://g.api.mega.co.nz/cs?id=1',
                                 data=json.dumps([{'a': 'g', 'g': 1, 'p': fid}]).encode(),
                                 headers={'Content-Type': 'application/json'})
    info = json.loads(urllib.request.urlopen(req).read())[0]
    if isinstance(info, int):
        sys.exit(f'MEGA API error {info}')
    attr = AES.new(aes_key, AES.MODE_CBC, b'\0' * 16).decrypt(b64d(info['at']))
    name = json.loads(attr.rstrip(b'\0').decode()[4:])['n']
    size = info['s']
    out = os.path.join(out_dir, name)
    print(f'{name} ({size / 2**20:.1f} MiB) -> {out}', flush=True)

    ctr = Counter.new(128, initial_value=int.from_bytes(iv, 'big'))
    dec = AES.new(aes_key, AES.MODE_CTR, counter=ctr)
    done = 0
    with urllib.request.urlopen(info['g']) as r, open(out + '.part', 'wb') as f:
        while chunk := r.read(1 << 20):
            f.write(dec.decrypt(chunk))
            done += len(chunk)
            if done % (100 << 20) < (1 << 20):
                print(f'  {done / 2**20:.0f} MiB', flush=True)
    os.replace(out + '.part', out)
    print('done', out)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
