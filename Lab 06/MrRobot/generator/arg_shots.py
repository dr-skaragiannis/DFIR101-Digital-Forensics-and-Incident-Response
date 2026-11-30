"""Screenshots of the public web pages a student uses for the ARG steps (map, Wikipedia)."""
import sys
from playwright.sync_api import sync_playwright

OUT = sys.argv[1]
PAGES = [
    ("W01_osm_gps_coney_island.png", "https://www.openstreetmap.org/?mlat=40.57523&mlon=-73.98052#map=18/40.57480/-73.97960", None, 6000),
    ("W02_wikipedia_wonder_wheel.png", "https://en.wikipedia.org/wiki/Wonder_Wheel", "table.infobox", 2500),
    ("W03_wikipedia_mr_robot_s1_episodes.png", "https://en.wikipedia.org/wiki/List_of_Mr._Robot_episodes", "#Season_1_\\(2015\\)", 2500),
    ("W04_wikipedia_mr_robot_cast.png", "https://en.wikipedia.org/wiki/Mr._Robot", "#Main", 2500),
]
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1400, "height": 900})
    for name, url, anchor, wait in PAGES:
        pg.goto(url, wait_until="domcontentloaded", timeout=60000)
        pg.wait_for_timeout(wait)
        if anchor:
            el = pg.locator(anchor).first
            el.scroll_into_view_if_needed()
            if anchor.startswith("#"):
                pg.evaluate("(s) => { const e = document.querySelector(s); window.scrollTo(0, e.getBoundingClientRect().top + window.scrollY - 20); }", anchor)
                pg.wait_for_timeout(800)
                pg.screenshot(path=f"{OUT}/{name}")
            else:
                el.screenshot(path=f"{OUT}/{name}")
        else:
            pg.screenshot(path=f"{OUT}/{name}")
        print("ok", name)
    b.close()
