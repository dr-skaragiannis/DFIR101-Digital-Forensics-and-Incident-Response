"""Fetch freely licensed photos from Wikimedia Commons and record attribution."""
import json, os, re, sys, urllib.parse, urllib.request

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
UA = {"User-Agent": "forensics-training-dataset/1.0 (educational use)"}
OK_LIC = ("public domain", "cc0", "cc by", "cc-by", "pd")

QUERIES = {
    "plant_exterior": "nuclear power plant cooling towers",
    "control_room": "nuclear power plant control room",
    "neon_street": "neon signs night city street rain",
    "server_room": "data center server racks",
    "usb_drive": "USB flash drive",
    "turbine_hall": "turbine hall power station",
    "night_skyline": "city skyline night neon",
    "badge_reader": "access control card reader",
}


def get(url):
    import time, urllib.error
    for i in range(6):
        try:
            time.sleep(8)
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code != 429: raise
            time.sleep(45 * (i + 1))
    raise RuntimeError("rate limited")


def search(q):
    params = {
        "action": "query", "format": "json", "generator": "search",
        "gsrsearch": f"{q} filetype:bitmap", "gsrnamespace": 6, "gsrlimit": 15,
        "prop": "imageinfo", "iiprop": "url|extmetadata|mime|size", "iiurlwidth": 1280,
    }
    data = json.loads(get("https://commons.wikimedia.org/w/api.php?" + urllib.parse.urlencode(params)))
    return list(data.get("query", {}).get("pages", {}).values())


attrib = json.load(open(os.path.join(OUT, "attribution.json"))) if os.path.exists(os.path.join(OUT, "attribution.json")) else []
done = {a["file"][:-4] for a in attrib}
for key, q in QUERIES.items():
    if key in done or os.path.exists(os.path.join(OUT, key + ".jpg")): continue
    for page in search(q):
        ii = page.get("imageinfo", [{}])[0]
        if ii.get("mime") != "image/jpeg":
            continue
        md = ii.get("extmetadata", {})
        lic = md.get("LicenseShortName", {}).get("value", "")
        if not any(k in lic.lower() for k in OK_LIC):
            continue
        url = ii.get("url") if ii.get("size", 0) < 6_000_000 else None
        if not url: continue
        artist = re.sub("<[^>]+>", "", md.get("Artist", {}).get("value", "unknown")).strip()
        data = get(url)
        path = os.path.join(OUT, key + ".jpg")
        open(path, "wb").write(data)
        attrib.append({"file": key + ".jpg", "title": page["title"], "license": lic,
                       "artist": artist, "source": ii.get("descriptionurl")})
        print(key, lic, page["title"], len(data))
        json.dump(attrib, open(os.path.join(OUT, "attribution.json"), "w"), indent=1)
        break
json.dump(attrib, open(os.path.join(OUT, "attribution.json"), "w"), indent=1)


