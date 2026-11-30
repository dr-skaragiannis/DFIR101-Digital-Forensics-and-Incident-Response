"""Fetch freely licensed photos (real NYC locations / hardware) from Wikimedia Commons and record attribution.
No stills, logos or artwork from the TV series are used."""
import json, os, re, sys, time, urllib.error, urllib.parse, urllib.request

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
UA = {"User-Agent": "forensics-training-dataset/1.0 (educational use)"}
OK_LIC = ("public domain", "cc0", "cc by", "cc-by", "pd")

QUERIES = {
    "wonder_wheel": "Wonder Wheel Coney Island",
    "coney_boardwalk": "Coney Island boardwalk",
    "coney_arcade": "Coney Island arcade Surf Avenue",
    "raspberry_pi": "Raspberry Pi 2 Model B v1.1",
    "goldfish": "goldfish aquarium",
    "times_square": "Times Square night",
    "tape_library": "tape library data center",
    "subway_car": "New York City Subway car interior",
}


def get(url):
    for i in range(6):
        try:
            time.sleep(6)
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code != 429:
                raise
            time.sleep(45 * (i + 1))
    raise RuntimeError("rate limited")


def search(q):
    params = {"action": "query", "format": "json", "generator": "search", "gsrsearch": f"{q} filetype:bitmap",
              "gsrnamespace": 6, "gsrlimit": 15, "prop": "imageinfo", "iiprop": "url|extmetadata|mime|size", "iiurlwidth": 1280}
    data = json.loads(get("https://commons.wikimedia.org/w/api.php?" + urllib.parse.urlencode(params)))
    return sorted(data.get("query", {}).get("pages", {}).values(), key=lambda p: p.get("index", 0))


apath = os.path.join(OUT, "attribution.json")
attrib = json.load(open(apath)) if os.path.exists(apath) else []
for key, q in QUERIES.items():
    if os.path.exists(os.path.join(OUT, key + ".jpg")):
        continue
    for page in search(q):
        ii = page.get("imageinfo", [{}])[0]
        if ii.get("mime") != "image/jpeg":
            continue
        md = ii.get("extmetadata", {})
        lic = md.get("LicenseShortName", {}).get("value", "")
        if not any(k in lic.lower() for k in OK_LIC):
            continue
        url = ii.get("thumburl") or ii.get("url")
        artist = re.sub("<[^>]+>", "", md.get("Artist", {}).get("value", "unknown")).strip()
        data = get(url)
        open(os.path.join(OUT, key + ".jpg"), "wb").write(data)
        attrib.append({"file": key + ".jpg", "title": page["title"], "license": lic, "artist": artist, "source": ii.get("descriptionurl")})
        print(key, "|", lic, "|", page["title"], len(data), flush=True)
        json.dump(attrib, open(apath, "w"), indent=1)
        break
json.dump(attrib, open(apath, "w"), indent=1)
print("done")

